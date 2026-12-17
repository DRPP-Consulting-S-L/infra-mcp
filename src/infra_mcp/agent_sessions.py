"""Authenticated local broker for persistent terminal sessions.

A new forced-command SSH connection starts for every MCP request. A per-OS-user
broker preserves a shell/PTY between those connections, without opening a TCP
listener or allowing one SSH identity to access another's sessions.

POSIX uses a pseudo terminal. Windows uses a persistent PowerShell process
with redirected pipes (interactive stdin/stdout, not full ConPTY emulation).
"""
from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

from multiprocessing.connection import Client, Listener

MAX_SESSIONS = 3
BUFFER_BYTES = 256 * 1024
INPUT_BYTES = 8192
READ_BYTES = 16 * 1024
MAX_SESSION_AGE = 900
MAX_SESSION_IDLE = 300


class SessionError(ValueError):
    pass


def _private_root() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    else:
        base = Path(tempfile.gettempdir())
    account = str(os.getuid()) if hasattr(os, "getuid") else os.environ.get("USERNAME", "unknown")
    key = f"{account}:{Path.home()}"
    name = "infra-mcp-terminal-" + hashlib.sha256(key.encode()).hexdigest()[:16]
    target = base / name
    target.mkdir(mode=0o700, exist_ok=True)
    info = target.lstat()
    if not stat.S_ISDIR(info.st_mode) or target.is_symlink():
        raise SessionError("untrusted_terminal_directory")
    if os.name != "nt":
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise SessionError("untrusted_terminal_directory")
    return target


def _address(root: Path) -> tuple[str, str]:
    if os.name == "nt":
        tag = hashlib.sha256(str(root).encode()).hexdigest()[:24]
        return r"\\.\pipe\infra-mcp-terminal-" + tag, "AF_PIPE"
    return str(root / "broker.sock"), "AF_UNIX"


def _secret(root: Path) -> bytes:
    file = root / "auth.key"
    try:
        fd = os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as writer:
            writer.write(secrets.token_bytes(32))
            writer.flush()
            os.fsync(writer.fileno())
    except FileExistsError:
        pass
    if file.is_symlink():
        raise SessionError("untrusted_terminal_auth")
    info = file.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size != 32:
        raise SessionError("untrusted_terminal_auth")
    if os.name != "nt" and (info.st_uid != os.geteuid() or
                            stat.S_IMODE(info.st_mode) & 0o077):
        raise SessionError("untrusted_terminal_auth")
    return file.read_bytes()


def _start_broker(root: Path) -> None:
    argv = [sys.executable, "-I", "-m", "infra_mcp.agent",
            "broker", "--root", str(root)]
    kwargs = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
              "stderr": subprocess.DEVNULL, "close_fds": True}
    if os.name == "nt":
        kwargs["creationflags"] = (getattr(subprocess, "DETACHED_PROCESS", 0)
                                   | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(argv, **kwargs)


def request(action: str, args: dict) -> dict:
    if type(action) is not str or type(args) is not dict:
        raise SessionError("invalid_terminal_request")
    root = _private_root()
    secret = _secret(root)
    address, family = _address(root)
    for attempt in range(24):
        try:
            client = Client(address, family=family, authkey=secret)
            try:
                client.send({"operation": action, "arguments": args})
                if not client.poll(5):
                    raise SessionError("terminal_broker_timeout")
                response = client.recv()
            finally:
                client.close()
            if type(response) is not dict or type(response.get("ok")) is not bool:
                raise SessionError("invalid_terminal_response")
            if not response["ok"]:
                raise SessionError(str(response.get("error", "terminal_operation_failed")))
            result = response.get("result")
            if type(result) is not dict:
                raise SessionError("invalid_terminal_response")
            return result
        except (ConnectionRefusedError, FileNotFoundError, OSError) as error:
            if attempt == 0:
                _start_broker(root)
            if attempt == 23:
                raise SessionError("terminal_broker_unavailable") from error
            time.sleep(0.1)
    raise SessionError("terminal_broker_unavailable")


class Session:
    def __init__(self, rows: int, cols: int):
        self.id = secrets.token_hex(16)
        self.created = self.last_use = time.monotonic()
        self.last_output = self.created
        self.data = bytearray()
        self.total = 0
        self.lock = threading.RLock()
        self.input_keys = {}
        self.master = None
        self.backend = "pipes" if os.name == "nt" else "pty"
        if os.name == "nt":
            self.proc = subprocess.Popen(
                ["powershell.exe", "-NoLogo", "-NoProfile", "-Command", "-"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, bufsize=0,
                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
            threading.Thread(target=self._capture_pipe, daemon=True).start()
            self._wait_windows_ready()
        else:
            import fcntl
            import pty
            import struct
            import termios
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ,
                        struct.pack("HHHH", rows, cols, 0, 0))
            try:
                self.proc = subprocess.Popen(
                    ["/bin/sh", "-i"], stdin=slave, stdout=slave, stderr=slave,
                    start_new_session=True, close_fds=True)
                self.master = master
            except BaseException:
                os.close(master)
                raise
            finally:
                os.close(slave)
            threading.Thread(target=self._capture_pty, daemon=True).start()

    def _wait_windows_ready(self):
        """Refuse a Windows session until its PowerShell command loop responds.

        Startup on hosted Windows runners can take longer than a client read
        window. A fixed random marker proves that the redirected stdin command
        was actually executed, not merely accepted by the parent pipe.
        """
        marker = ("INFRA_MCP_READY_" + secrets.token_hex(12)).encode("ascii")
        command = b"Write-Output '" + marker + b"'\r\n"
        try:
            if self.proc.stdin.write(command) != len(command):
                raise SessionError("windows_terminal_startup_short_write")
            self.proc.stdin.flush()
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                with self.lock:
                    if marker in self.data:
                        # No client has a cursor yet. Discard only startup
                        # chatter, not any user-supplied command or output.
                        self.data.clear()
                        self.total = 0
                        return
                if self.proc.poll() is not None:
                    raise SessionError("windows_terminal_startup_exited")
                time.sleep(0.03)
            raise SessionError("windows_terminal_startup_timeout")
        except BaseException:
            self.close()
            raise

    def _append(self, chunk: bytes):
        if not chunk:
            return
        with self.lock:
            self.data.extend(chunk)
            self.total += len(chunk)
            if len(self.data) > BUFFER_BYTES:
                del self.data[:-BUFFER_BYTES]
            self.last_output = time.monotonic()

    def _capture_pipe(self):
        try:
            while True:
                block = self.proc.stdout.read(4096)
                if not block:
                    break
                self._append(block)
        except (OSError, ValueError):
            # Closing the pipe during a failed startup or normal shutdown
            # can race with the background reader.
            pass

    def _capture_pty(self):
        try:
            while True:
                try:
                    block = os.read(self.master, 4096)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not block:
                    break
                self._append(block)
        except OSError:
            pass

    def expired(self) -> bool:
        now = time.monotonic()
        return (now - self.created > MAX_SESSION_AGE or
                now - self.last_use > MAX_SESSION_IDLE)

    def write(self, encoded: str, key: str) -> dict:
        if (type(encoded) is not str or len(encoded) > 11000
                or type(key) is not str or not 1 <= len(key) <= 128):
            raise SessionError("invalid_terminal_input")
        try:
            data = base64.b64decode(encoded, validate=True)
        except (ValueError, base64.binascii.Error):
            raise SessionError("invalid_terminal_input") from None
        if not data or len(data) > INPUT_BYTES:
            raise SessionError("invalid_terminal_input")
        with self.lock:
            digest = hashlib.sha256(data).hexdigest()
            if key in self.input_keys:
                if self.input_keys[key] != digest:
                    raise SessionError("terminal_idempotency_conflict")
                return {"bytes": len(data), "duplicate": True}
            if self.proc.poll() is not None:
                raise SessionError("terminal_already_exited")
            if self.backend == "pty":
                import select
                _, writable, _ = select.select([], [self.master], [], 2)
                if not writable:
                    raise SessionError("terminal_input_backpressure")
                sent = os.write(self.master, data)
            else:
                sent = self.proc.stdin.write(data)
                self.proc.stdin.flush()
            if sent != len(data):
                raise SessionError("terminal_short_input")
            self.last_use = time.monotonic()
            self.input_keys[key] = digest
            if len(self.input_keys) > 128:
                self.input_keys.pop(next(iter(self.input_keys)))
            return {"bytes": sent, "duplicate": False}

    def read(self, cursor: int, limit: int) -> dict:
        if (type(cursor) is not int or cursor < 0 or type(limit) is not int
                or not 1 <= limit <= READ_BYTES):
            raise SessionError("invalid_terminal_cursor")
        with self.lock:
            self.last_use = time.monotonic()
            start = self.total - len(self.data)
            if cursor > self.total:
                raise SessionError("invalid_terminal_cursor")
            missed = max(0, start - cursor)
            cursor = max(cursor, start)
            block = bytes(self.data[cursor-start:cursor-start+limit])
            return {
                "data_base64": base64.b64encode(block).decode("ascii"),
                "cursor": cursor + len(block), "lost_bytes": missed,
                "running": self.proc.poll() is None,
                "exit_code": self.proc.poll(), "backend": self.backend,
            }

    def resize(self, rows: int, cols: int) -> dict:
        if (type(rows) is not int or not 2 <= rows <= 200
                or type(cols) is not int or not 20 <= cols <= 400):
            raise SessionError("invalid_terminal_size")
        self.last_use = time.monotonic()
        if self.master is None:
            return {"resized": False, "reason": "windows_pipes_no_conpty"}
        import fcntl
        import struct
        import termios
        fcntl.ioctl(self.master, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGWINCH)
            except ProcessLookupError:
                pass
        return {"resized": True, "rows": rows, "cols": cols}

    def close(self):
        if self.proc.poll() is None:
            if os.name == "nt":
                try:
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(self.proc.pid)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   check=False, timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            else:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if self.proc.poll() is None:
                self.proc.kill()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self.backend == "pipes":
            for stream in (self.proc.stdin, self.proc.stdout):
                if stream is not None and not stream.closed:
                    try:
                        stream.close()
                    except OSError:
                        pass
        if self.master is not None:
            os.close(self.master)
            self.master = None


class Broker:
    def __init__(self):
        self.sessions: dict[str, Session] = {}
        self.open_keys: dict[str, tuple[str, int, int]] = {}
        self.lock = threading.RLock()
        self.last_use = time.monotonic()

    def sweep(self):
        with self.lock:
            for token, session in list(self.sessions.items()):
                if session.expired():
                    session.close()
                    del self.sessions[token]
            valid = set(self.sessions)
            self.open_keys = {k: v for k, v in self.open_keys.items() if v[0] in valid}

    def dispatch(self, operation: str, args: dict) -> dict:
        if type(operation) is not str or type(args) is not dict:
            raise SessionError("invalid_terminal_request")
        with self.lock:
            self.last_use = time.monotonic()
            self.sweep()
            if operation == "open":
                key = args.get("idempotency_key")
                rows, cols = args.get("rows", 24), args.get("cols", 80)
                if (type(key) is not str or not 1 <= len(key) <= 128
                        or type(rows) is not int or not 2 <= rows <= 200
                        or type(cols) is not int or not 20 <= cols <= 400):
                    raise SessionError("invalid_terminal_open")
                if key in self.open_keys:
                    token, original_rows, original_cols = self.open_keys[key]
                    if (rows, cols) != (original_rows, original_cols):
                        raise SessionError("terminal_idempotency_conflict")
                    session = self.sessions[token]
                else:
                    if len(self.sessions) >= MAX_SESSIONS:
                        raise SessionError("terminal_session_limit")
                    session = Session(rows, cols)
                    self.sessions[session.id] = session
                    self.open_keys[key] = (session.id, rows, cols)
                return {"session_id": session.id, "backend": session.backend,
                        "ttl_seconds": MAX_SESSION_AGE, "idle_seconds": MAX_SESSION_IDLE}
            token = args.get("session_id")
            if type(token) is not str or token not in self.sessions:
                raise SessionError("terminal_session_not_found")
            session = self.sessions[token]
            if operation == "read":
                return session.read(args.get("cursor", 0), args.get("limit", READ_BYTES))
            if operation == "input":
                return session.write(args.get("data_base64"), args.get("idempotency_key"))
            if operation == "resize":
                return session.resize(args.get("rows"), args.get("cols"))
            if operation == "close":
                session.close()
                del self.sessions[token]
                self.open_keys = {k: v for k, v in self.open_keys.items() if v[0] != token}
                return {"closed": True}
            raise SessionError("invalid_terminal_operation")


def serve_broker(root: Path) -> int:
    if root != _private_root():
        raise SessionError("untrusted_terminal_broker_root")
    address, family = _address(root)
    secret = _secret(root)
    if family == "AF_UNIX":
        socket = Path(address)
        if socket.exists() or socket.is_symlink():
            if socket.is_symlink() or not stat.S_ISSOCK(socket.lstat().st_mode):
                raise SessionError("untrusted_terminal_socket")
            socket.unlink()
    # One broker per OS identity. Hold the lock for the entire broker lifetime.
    lockfile = root / "broker.lock"
    lockfd = os.open(lockfile, os.O_CREAT | os.O_RDWR, 0o600)
    if os.name == "nt":
        import msvcrt
        os.lseek(lockfd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(lockfd, msvcrt.LK_NBLCK, 1)
        except OSError:
            os.close(lockfd)
            return 0
    else:
        import fcntl
        try:
            fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lockfd)
            return 0
    listener = Listener(address, family=family, authkey=secret)
    if family == "AF_UNIX":
        os.chmod(address, 0o600)
    broker = Broker()

    def maintenance():
        while True:
            time.sleep(4)
            broker.sweep()
            if not broker.sessions and time.monotonic() - broker.last_use > 600:
                listener.close()
                os._exit(0)

    threading.Thread(target=maintenance, daemon=True).start()
    try:
        while True:
            connection = listener.accept()
            def handle(conn):
                try:
                    incoming = conn.recv()
                    if type(incoming) is not dict:
                        raise SessionError("invalid_terminal_request")
                    result = broker.dispatch(incoming.get("operation"), incoming.get("arguments"))
                    conn.send({"ok": True, "result": result})
                except (SessionError, ValueError, OSError, TypeError) as error:
                    label = str(error)
                    if not label.isascii() or len(label) > 100:
                        label = "terminal_operation_failed"
                    try:
                        conn.send({"ok": False, "error": label})
                    except (EOFError, OSError):
                        pass
                finally:
                    conn.close()
            threading.Thread(target=handle, args=(connection,), daemon=True).start()
    finally:
        for session in broker.sessions.values():
            session.close()
        listener.close()
        os.close(lockfd)
    return 0
