"""Forced-command SSH dispatcher for structured, bounded host operations.

Install this file on each target and configure the restricted SSH account to
run it as its forced command. The SSH client sends one versioned JSON request
on stdin; the dispatcher never interprets caller data as a shell command.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import socket
import stat
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = 1
MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
MAX_FILE_BYTES = 16 * 1024
MAX_READ_BYTES = 64 * 1024
MAX_ENTRIES = 200
_ID = re.compile(r"[0-9a-f]{32}\Z")
_SERVICE = re.compile(r"[A-Za-z0-9_.@-]{1,100}\Z")


class DispatchError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _dispatch_account() -> str:
    """Use the OS identity, preserving a verified sudo caller when root."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        name = ctypes.create_unicode_buffer(257)
        length = wintypes.DWORD(len(name))
        api = ctypes.WinDLL("advapi32", use_last_error=True)
        if not api.GetUserNameW(name, ctypes.byref(length)) or not name.value:
            raise DispatchError("windows_identity_unavailable")
        return name.value
    import pwd
    effective = os.geteuid()
    if effective == 0:
        uid, name = os.environ.get("SUDO_UID"), os.environ.get("SUDO_USER")
        if uid is not None or name is not None:
            if not isinstance(uid, str) or not re.fullmatch(r"[1-9][0-9]{0,11}", uid) or not isinstance(name, str):
                raise DispatchError("sudo_identity_invalid")
            try:
                original = pwd.getpwuid(int(uid))
            except (KeyError, OverflowError):
                raise DispatchError("sudo_identity_invalid") from None
            if original.pw_name != name:
                raise DispatchError("sudo_identity_invalid")
            return original.pw_name
    try:
        return pwd.getpwuid(effective).pw_name
    except KeyError:
        raise DispatchError("os_identity_unavailable") from None


def _windows_sam_account() -> str:
    """Read DOMAIN\\account from the Windows security context, not the environment."""
    import ctypes
    from ctypes import wintypes
    name = ctypes.create_unicode_buffer(1024)
    length = wintypes.ULONG(len(name))
    api = ctypes.WinDLL("secur32", use_last_error=True)
    if not api.GetUserNameExW(2, name, ctypes.byref(length)) or not name.value:
        raise DispatchError("windows_identity_unavailable")
    return name.value


def _config_path() -> Path:
    configured = os.environ.get("INFRA_MCP_DISPATCH_CONFIG")
    if configured:
        return Path(configured)
    if os.name == "nt":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "InfraMCP" / "dispatcher.json"
    return Path("/etc/infra-mcp/dispatcher.json")


def _load_config() -> dict[str, Any]:
    try:
        config_path = _config_path()
        if os.name != "nt":
            config_stat=config_path.stat()
            if config_stat.st_uid!=0 or stat.S_IMODE(config_stat.st_mode) & 0o022:
                raise DispatchError("dispatcher_config_permissions_invalid")
        value = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise DispatchError("dispatcher_not_configured") from None
    allowed={"read_roots","write_roots","observe_users","admin_users","shell_users",
             "managed_users","recipes","owner_recipes","docker_socket","read_services",
             "admin_services","admin_process_names","workspaces","admin_exec_users",
             "production_restrict_roles"}
    if type(value) is not dict or set(value)-allowed:
        raise DispatchError("invalid_dispatcher_config")
    for key in ("read_roots","write_roots","observe_users","admin_users","shell_users",
                "managed_users","read_services","admin_services","admin_process_names"):
        if type(value.get(key, [])) is not list or not all(isinstance(x, str) and x for x in value.get(key, [])):
            raise DispatchError("invalid_dispatcher_config")
    recipes=value.get("recipes",{})
    if type(recipes) is not dict or any(
        not isinstance(k,str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}",k)
        or type(v) is not dict or set(v)!={"command","sha256"}
        or not isinstance(v["command"],str) or not v["command"] or len(v["command"])>32768
        or "\x00" in v["command"] or not isinstance(v["sha256"],str)
        or not re.fullmatch(r"[0-9a-f]{64}",v["sha256"])
        or hashlib.sha256(v["command"].encode("utf-8")).hexdigest()!=v["sha256"]
        for k,v in recipes.items()
    ):
        raise DispatchError("invalid_dispatcher_config")
    # Public releases do not include machine-specific owner maintenance recipes.
    if value.get("owner_recipes", {}) != {}:
        raise DispatchError("owner_recipes_require_independent_owner_policy")
    # The production dispatcher currently has no admin-exec broker operation.
    # Accept its existing empty configuration, but never silently enable one.
    if value.get("admin_exec_users", []) != []:
        raise DispatchError("admin_exec_not_supported")
    if "production_restrict_roles" in value:
        if value["production_restrict_roles"] is not True or os.name != "posix":
            raise DispatchError("production_roles_configuration_invalid")
        roles = [set(value.get(k, [])) for k in ("observe_users", "admin_users", "shell_users")]
        if any(len(group) != 1 for group in roles) or any(
                roles[i] & roles[j] for i in range(3) for j in range(i + 1, 3)):
            raise DispatchError("production_roles_must_be_distinct")
        if (value.get("managed_users") or value.get("owner_recipes") or value.get("recipes")
                or value.get("workspaces") or value.get("docker_socket")):
            raise DispatchError("production_control_plane_must_be_separate")
        if not value.get("read_roots") or not value.get("write_roots"):
            raise DispatchError("production_roots_required")
    return value


def _inside(path: Path, roots: list[str]) -> Path:
    try:
        candidate = path.expanduser().resolve(strict=False)
        allowed = [Path(item).expanduser().resolve(strict=True) for item in roots]
    except (OSError, RuntimeError):
        raise DispatchError("invalid_path") from None
    for root in allowed:
        try:
            if os.path.commonpath((str(candidate), str(root))) == str(root):
                return candidate
        except ValueError:
            continue
    raise DispatchError("path_outside_approved_roots")


def _path(args: dict[str, Any], field: str, roots: list[str]) -> Path:
    raw = args.get(field)
    if not isinstance(raw, str) or not raw or len(raw) > 2048 or "\x00" in raw:
        raise DispatchError("invalid_path")
    return _inside(Path(raw), roots)


def _hash(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except FileNotFoundError:
        return None


@contextmanager
def _file_lock(path: Path):
    """Serialize content checks and file publishes across SSH sessions."""
    with _open_lock(_lock_path(path)):
        yield


@contextmanager
def _file_locks(paths: list[Path]):
    with ExitStack() as stack:
        locks=sorted({_lock_path(path) for path in paths},key=lambda item:os.path.normcase(str(item)))
        for lock in locks:
            stack.enter_context(_open_lock(lock))
        yield


def _lock_path(path: Path)->Path:
    key=hashlib.sha256(os.path.normcase(str(path)).encode("utf-8")).hexdigest()[:24]
    return path.parent/(".infra-mcp-lock-"+key)


@contextmanager
def _open_lock(lock_path: Path):
    with lock_path.open("a+b") as stream:
        if os.name=="nt":
            import msvcrt
            stream.seek(0,os.SEEK_END)
            if stream.tell()==0:
                stream.write(b"0")
                stream.flush()
            stream.seek(0)
            msvcrt.locking(stream.fileno(),msvcrt.LK_LOCK,1)
            try: yield
            finally:
                stream.seek(0)
                msvcrt.locking(stream.fileno(),msvcrt.LK_UNLCK,1)
        else:
            import fcntl
            fcntl.flock(stream.fileno(),fcntl.LOCK_EX)
            try: yield
            finally: fcntl.flock(stream.fileno(),fcntl.LOCK_UN)


def _read_file(args: dict[str, Any], cfg: dict[str, Any]) -> str:
    path = _path(args, "path", cfg.get("read_roots", []))
    limit = args.get("max_bytes", MAX_READ_BYTES)
    if type(limit) is not int or not 1 <= limit <= MAX_READ_BYTES:
        raise DispatchError("invalid_limit")
    with path.open("rb") as stream:
        return base64.b64encode(stream.read(limit)).decode("ascii")


def _list_directory(args: dict[str, Any], cfg: dict[str, Any]) -> list[dict[str, Any]]:
    path = _path(args, "path", cfg.get("read_roots", []))
    limit = args.get("limit", MAX_ENTRIES)
    if type(limit) is not int or not 1 <= limit <= MAX_ENTRIES:
        raise DispatchError("invalid_limit")
    rows = []
    with os.scandir(path) as entries:
        for entry in entries:
            if len(rows) >= limit:
                break
            if entry.name.startswith(".infra-mcp-lock-"):
                continue
            try:
                rows.append({"name": entry.name, "is_directory": entry.is_dir(follow_symlinks=False),
                             "size": entry.stat(follow_symlinks=False).st_size})
            except OSError:
                continue
    return rows


def _write_file(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    path = _path(args, "path", cfg.get("write_roots", []))
    encoded = args.get("content_base64")
    if not isinstance(encoded, str) or len(encoded) > ((MAX_FILE_BYTES + 2) // 3) * 4:
        raise DispatchError("invalid_content")
    try:
        data = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error):
        raise DispatchError("invalid_content") from None
    if len(data) > MAX_FILE_BYTES:
        raise DispatchError("file_too_large")
    overwrite = args.get("overwrite", False)
    if type(overwrite) is not bool:
        raise DispatchError("invalid_overwrite")
    expected = args.get("expected_sha256")
    if expected is not None and (not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected)):
        raise DispatchError("invalid_expected_hash")
    if not path.parent.is_dir():
        raise DispatchError("parent_missing")
    with _file_lock(path):
        current = _hash(path)
        if expected is not None and current != expected:
            raise DispatchError("content_changed")
        if current is not None and not overwrite:
            raise DispatchError("already_exists")
        if current is not None and overwrite and expected is None:
            raise DispatchError("expected_hash_required")
        tmp_name = None
        try:
            # NamedTemporaryFile forces 0600, masking the workspace's default
            # observer ACL on POSIX. Let a new file inherit that ACL with a
            # group mask allowing read/write, while never granting other access.
            tmp_name = str(path.parent / (".infra-mcp-" + secrets.token_hex(16)))
            fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o660)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            if current is not None:
                # Preserve existing permissions and extended ACLs on replacement.
                shutil.copystat(path, tmp_name)
            if current is None:
                # Hard-link creation is atomic and refuses a concurrent creator.
                os.link(tmp_name, path)
                os.unlink(tmp_name)
            else:
                os.replace(tmp_name, path)
            tmp_name = None
        finally:
            if tmp_name and os.path.exists(tmp_name):
                os.unlink(tmp_name)
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _mkdir(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, str]:
    path = _path(args, "path", cfg.get("write_roots", []))
    path.mkdir()
    return {"path": str(path), "created": "true"}


def _move(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, str]:
    roots = cfg.get("write_roots", [])
    source = _path(args, "path", roots)
    destination = _path(args, "destination", roots)
    if source==destination or source.is_dir():
        raise DispatchError("invalid_move")
    overwrite = args.get("overwrite", False)
    if type(overwrite) is not bool:
        raise DispatchError("invalid_overwrite")
    if not destination.parent.is_dir():
        raise DispatchError("parent_missing")
    expected_source=args.get("expected_sha256")
    expected_destination=args.get("expected_destination_sha256")
    if not isinstance(expected_source,str) or not re.fullmatch(r"[0-9a-f]{64}",expected_source):
        raise DispatchError("expected_hash_required")
    if expected_destination is not None and (not isinstance(expected_destination,str)
            or not re.fullmatch(r"[0-9a-f]{64}",expected_destination)):
        raise DispatchError("invalid_expected_hash")
    with _file_locks([source,destination]):
        if _hash(source)!=expected_source:
            raise DispatchError("content_changed")
        current_destination=_hash(destination)
        if current_destination is not None and not overwrite:
            raise DispatchError("already_exists")
        if overwrite and current_destination is not None:
            if expected_destination is None or current_destination!=expected_destination:
                raise DispatchError("destination_content_changed")
            os.replace(source,destination)
        else:
            # A hard link gives same-filesystem atomic no-clobber semantics.
            os.link(source,destination)
            os.unlink(source)
    return {"path": str(source), "destination": str(destination), "moved": "true"}


def _delete_file(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, str]:
    path = _path(args, "path", cfg.get("write_roots", []))
    expected = args.get("expected_sha256")
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise DispatchError("expected_hash_required")
    with _file_lock(path):
        if _hash(path) != expected:
            raise DispatchError("content_changed")
        recovery=path.with_name(".infra-mcp-deleted-"+secrets.token_hex(8))
        os.rename(path,recovery)
    return {"path": str(path), "deleted": "true", "recovery_path": str(recovery)}


def _chmod(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    path = _path(args, "path", cfg.get("write_roots", []))
    mode = args.get("mode")
    if type(mode) is not int or not 0 <= mode <= 0o777:
        raise DispatchError("invalid_mode")
    if os.name == "nt":
        if mode not in {0o444,0o644}:
            raise DispatchError("unsupported_windows_permission_mode")
        path.chmod(stat.S_IREAD if mode==0o444 else stat.S_IREAD|stat.S_IWRITE)
        return {"path":str(path),"mode":oct(mode),"mapping":"windows_read_only_attribute"}
    path.chmod(mode)
    return {"path": str(path), "mode": oct(mode)}


def _process_action(args: dict[str, Any],cfg: dict[str,Any]) -> dict[str, Any]:
    pid=args.get("pid")
    if type(pid) is not int or pid<5 or pid==os.getpid():
        raise DispatchError("invalid_pid")
    if os.name == "nt":
        script="$ErrorActionPreference='Stop'; Get-Process -Id ([int]$env:INFRA_MCP_PID) -IncludeUserName | Select-Object ProcessName,UserName | ConvertTo-Json -Compress"
        code,stdout,_=_run_bounded(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],15,
                                   env={**os.environ,"INFRA_MCP_PID":str(pid)})
        try: process=json.loads(stdout.decode("utf-8","replace"))
        except ValueError: process={}
        expected_owner=_windows_sam_account().casefold()
        if (code or not isinstance(process,dict)
                or process.get("ProcessName") not in cfg.get("admin_process_names",[])
                or str(process.get("UserName","")).casefold()!=expected_owner):
            raise DispatchError("process_not_approved")
        stop="$ErrorActionPreference='Stop'; Stop-Process -Id ([int]$env:INFRA_MCP_PID) -ErrorAction Stop"
        code,_,_=_run_bounded(["powershell.exe","-NoProfile","-NonInteractive","-Command",stop],15,
                              env={**os.environ,"INFRA_MCP_PID":str(pid)})
        if code: raise DispatchError("process_action_failed")
    else:
        import signal
        try:
            name=Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
            status=Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
            uid_line=next(line for line in status.splitlines() if line.startswith("Uid:"))
            real_uid=int(uid_line.split()[1])
        except (OSError,StopIteration,ValueError):
            raise DispatchError("process_not_found") from None
        if name not in cfg.get("admin_process_names",[]) or real_uid!=os.getuid():
            raise DispatchError("process_not_approved")
        try: os.kill(pid,signal.SIGTERM)
        except ProcessLookupError: raise DispatchError("process_not_found") from None
    return {"pid":pid,"signal":"terminate_requested"}


def _processes(args: dict[str, Any]) -> list[dict[str, Any]]:
    limit = args.get("limit", 100)
    if type(limit) is not int or not 1 <= limit <= MAX_ENTRIES:
        raise DispatchError("invalid_limit")
    if os.name == "nt":
        import subprocess
        script = "$ErrorActionPreference='Stop'; Get-Process | Sort-Object Id | Select-Object -First $env:INFRA_MCP_LIMIT Id,ProcessName,CPU,WorkingSet64 | ConvertTo-Json -Compress"
        proc = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                              env={**os.environ, "INFRA_MCP_LIMIT": str(limit)},
                              capture_output=True, timeout=15, check=False)
        if proc.returncode:
            raise DispatchError("process_query_failed")
        rows = json.loads(proc.stdout.decode("utf-8", "replace") or "[]")
        if isinstance(rows, dict):
            rows = [rows]
        return [{"pid": int(row["Id"]), "name": str(row.get("ProcessName", ""))[:128],
                 "cpu_seconds": row.get("CPU"), "memory_bytes": row.get("WorkingSet64")}
                for row in rows[:limit] if isinstance(row, dict) and "Id" in row]
    rows = []
    proc_root = Path("/proc")
    for item in sorted(proc_root.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else 2**63):
        if not item.name.isdigit():
            continue
        try:
            raw = (item / "stat").read_text(encoding="utf-8")
            name = raw[raw.find("(") + 1:raw.rfind(")")]
            rest = raw[raw.rfind(")") + 2:].split()
            rows.append({"pid": int(item.name), "parent_pid": int(rest[1]), "state": rest[0], "name": name[:128]})
        except (OSError, ValueError, IndexError):
            continue
        if len(rows) >= limit:
            break
    return rows


def _run_bounded(argv: list[str],timeout: float,env: dict[str,str] | None=None,
                 limit: int=MAX_RESPONSE_BYTES) -> tuple[int,bytes,bytes]:
    """Run a fixed-argv query while draining and bounding both output pipes."""
    import subprocess
    import threading
    try:
        proc=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
    except OSError:
        raise DispatchError("host_command_unavailable") from None
    output={"stdout":bytearray(),"stderr":bytearray()}
    def drain(pipe,buffer):
        while True:
            chunk=pipe.read(4096)
            if not chunk: break
            available=max(0,limit-len(buffer))
            buffer.extend(chunk[:available])
    threads=[threading.Thread(target=drain,args=(proc.stdout,output["stdout"]),daemon=True),
             threading.Thread(target=drain,args=(proc.stderr,output["stderr"]),daemon=True)]
    for thread in threads: thread.start()
    try:
        code=proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        for thread in threads: thread.join(timeout=2)
        raise DispatchError("operation_timeout_remote_state_unknown") from None
    for thread in threads: thread.join(timeout=2)
    return code,bytes(output["stdout"]),bytes(output["stderr"])


def _service(args: dict[str, Any],cfg: dict[str,Any]) -> dict[str, Any]:
    name, action = args.get("service"), args.get("action")
    if not isinstance(name, str) or not _SERVICE.fullmatch(name):
        raise DispatchError("invalid_service")
    if action not in {"status", "start", "stop", "restart"}:
        raise DispatchError("invalid_service_action")
    allowed=cfg.get("read_services",[]) if action=="status" else cfg.get("admin_services",[])
    if name not in allowed:
        raise DispatchError("service_not_approved")
    if os.name == "nt":
        script = "$ErrorActionPreference='Stop'; $n=$env:INFRA_MCP_SERVICE; $a=$env:INFRA_MCP_ACTION; switch($a){'status'{Get-Service -Name $n | Select-Object Name,Status | ConvertTo-Json -Compress};'start'{Start-Service -Name $n};'stop'{Stop-Service -Name $n};'restart'{Restart-Service -Name $n}}"
        code,stdout,_=_run_bounded(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],30,
                                   env={**os.environ,"INFRA_MCP_SERVICE":name,"INFRA_MCP_ACTION":action})
    else:
        verb = "is-active" if action == "status" else action
        code,stdout,_=_run_bounded(["systemctl",verb,"--",name],30)
    return {"exit_code": code, "stdout": stdout.decode("utf-8", "replace")[:8192],
            "stderr": "" if code == 0 else "service_operation_failed"}


def _list_services(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    if args:
        raise DispatchError("service_list_takes_no_arguments")
    readable = sorted(set(cfg.get("read_services", [])))
    manageable = set(cfg.get("admin_services", []))
    return {"services": [
        {"name": name, "managed_action_available": name in manageable}
        for name in readable[:200]
    ], "truncated": len(readable) > 200}


def _service_logs(args: dict[str, Any],cfg: dict[str,Any]) -> dict[str, Any]:
    name, limit = args.get("service"), args.get("limit", 100)
    if not isinstance(name, str) or not _SERVICE.fullmatch(name) or type(limit) is not int or not 1 <= limit <= 500:
        raise DispatchError("invalid_log_request")
    if name not in cfg.get("read_services",[]):
        raise DispatchError("service_not_approved")
    if os.name == "nt":
        script = "Get-WinEvent -FilterHashtable @{LogName='System';ProviderName=$env:INFRA_MCP_SERVICE} -MaxEvents ([int]$env:INFRA_MCP_LIMIT) -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,LevelDisplayName,Message | ConvertTo-Json -Compress"
        code,stdout,_=_run_bounded(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],30,
                                   env={**os.environ,"INFRA_MCP_SERVICE":name,"INFRA_MCP_LIMIT":str(limit)})
    else:
        code,stdout,_=_run_bounded(["journalctl","--no-pager","-u",name,"-n",str(limit),"-o","short-iso"],30)
    return {"exit_code": code, "output": stdout.decode("utf-8", "replace")[:65536]}


def _system_info() -> dict[str, Any]:
    return {"hostname": socket.gethostname(), "platform": platform.platform(),
            "architecture": platform.machine(), "python": platform.python_version(),
            "cpu_count": os.cpu_count()}


def _windows_memory_bytes() -> dict[str, int]:
    """Read memory through the unprivileged Win32 API, without PowerShell/WMI."""
    import ctypes

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    status = MEMORYSTATUSEX()
    status.dwLength = ctypes.sizeof(status)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        raise OSError("memory_counter_unavailable")
    return {"total":int(status.ullTotalPhys), "available":int(status.ullAvailPhys)}


def _windows_cpu_percent() -> float:
    """Sample GetSystemTimes across 100 ms; the kernel total includes idle time."""
    import ctypes
    import time

    class FILETIME(ctypes.Structure):
        _fields_ = [("low", ctypes.c_ulong), ("high", ctypes.c_ulong)]

    def snapshot() -> tuple[int, int]:
        idle, kernel, user = FILETIME(), FILETIME(), FILETIME()
        if not ctypes.windll.kernel32.GetSystemTimes(
            ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
        ):
            raise OSError("cpu_counter_unavailable")
        def value(v: FILETIME) -> int:
            return (int(v.high) << 32) | int(v.low)
        return value(idle), value(kernel) + value(user)

    first_idle, first_total = snapshot()
    time.sleep(0.1)
    second_idle, second_total = snapshot()
    elapsed = second_total - first_total
    if elapsed <= 0:
        raise ValueError("cpu_sample_unavailable")
    busy = elapsed - (second_idle - first_idle)
    return round(max(0.0, min(100.0, 100.0 * busy / elapsed)), 1)


def _resources() -> dict[str, Any]:
    result: dict[str, Any] = {"cpu_count": os.cpu_count(), "load_average": None,
                              "memory_bytes": None, "disk": shutil.disk_usage(Path.cwd())._asdict()}
    if hasattr(os, "getloadavg"):
        result["load_average"] = os.getloadavg()
    if os.name != "nt":
        try:
            values = {}
            for line in Path("/proc/meminfo").read_text().splitlines():
                key, value = line.split(":", 1)
                if key in {"MemTotal", "MemAvailable"}:
                    values[key] = int(value.strip().split()[0]) * 1024
            result["memory_bytes"] = values
        except (OSError, ValueError):
            pass
        try:
            network = {}
            for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
                iface, values = line.split(":", 1)
                cols = [int(x) for x in values.split()]
                network[iface.strip()[:64]] = {
                    "received_bytes": cols[0], "transmitted_bytes": cols[8]
                }
            result["network_bytes"] = network
        except (OSError, ValueError, IndexError):
            pass
    else:
        unavailable = {}
        try:
            result["memory_bytes"] = _windows_memory_bytes()
        except (OSError, AttributeError, ValueError, TypeError):
            unavailable["memory"] = "counter_unavailable"
        try:
            result["cpu_load_percent"] = _windows_cpu_percent()
        except (OSError, AttributeError, ValueError, TypeError):
            unavailable["cpu"] = "counter_unavailable"

        # Network adapter statistics can be denied to restricted SSH identities.
        # Report an explicit reason, never a raw PowerShell error or internal path.
        script = ("Get-NetAdapterStatistics | Select-Object Name,ReceivedBytes,SentBytes"
                  " | ConvertTo-Json -Compress")
        try:
            code, stdout, _ = _run_bounded(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], 15
            )
            if code:
                raise ValueError("adapter_query_failed")
            values = json.loads(stdout.decode("utf-8") or "[]")
            if isinstance(values, dict):
                values = [values]
            if not isinstance(values, list):
                raise ValueError("invalid_adapter_result")
            result["network_bytes"] = [
                {"name": row.get("Name"), "received_bytes": row.get("ReceivedBytes"),
                 "transmitted_bytes": row.get("SentBytes")}
                for row in values if isinstance(row, dict)
            ][:MAX_ENTRIES]
        except (DispatchError, ValueError, TypeError, UnicodeError):
            unavailable["network"] = "counter_unavailable"
        if unavailable:
            result["unavailable_metrics"] = unavailable
    return result


def _run_configured_recipe(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    # Managed recipes remain owner-provisioned and hash-bound. General
    # execution is a separate unrestricted role and owner grant.
    if os.name == "posix":
        import pwd
        user = pwd.getpwuid(os.geteuid()).pw_name
    else:
        user = _dispatch_account()
    if user not in cfg.get("managed_users", []) or user in cfg.get("admin_users", []):
        raise DispatchError("recipe_identity_not_enabled")
    recipe_id = args.get("recipe_id")
    candidates = cfg.get("recipes", {})
    recipe = candidates.get(recipe_id) if isinstance(recipe_id, str) else None
    if not recipe or args.get("command_sha256") != recipe["sha256"]:
        raise DispatchError("recipe_not_provisioned")
    return _execute_command(recipe["command"], 90)


def _execute_command(command: str, timeout: float) -> dict[str, Any]:
    """Bound output memory and time; termination can leave descendants running."""
    import subprocess
    import threading
    shell=["powershell.exe","-NoProfile","-NonInteractive","-Command",command] if os.name=="nt" else ["/bin/sh","-lc",command]
    try:
        proc=subprocess.Popen(shell,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    except OSError:
        raise DispatchError("command_executor_unavailable") from None
    captured={"stdout":bytearray(),"stderr":bytearray()}
    def drain(pipe,buffer):
        while True:
            chunk=pipe.read(4096)
            if not chunk: break
            remaining=max(0,MAX_RESPONSE_BYTES-len(buffer))
            buffer.extend(chunk[:remaining])
    threads=[threading.Thread(target=drain,args=(proc.stdout,captured["stdout"]),daemon=True),
             threading.Thread(target=drain,args=(proc.stderr,captured["stderr"]),daemon=True)]
    for thread in threads: thread.start()
    try:
        code=proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        for thread in threads: thread.join(timeout=2)
        raise DispatchError("operation_timeout_remote_state_unknown") from None
    for thread in threads: thread.join(timeout=2)
    return {"exit_code":code,"stdout":captured["stdout"].decode("utf-8","replace"),
            "stderr":captured["stderr"].decode("utf-8","replace")}


def _docker_status(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    limit = args.get("limit", 100)
    if type(limit) is not int or not 1 <= limit <= MAX_ENTRIES:
        raise DispatchError("invalid_limit")
    socket_path=cfg.get("docker_socket")
    if os.name=="nt":
        raise DispatchError("docker_unsupported_platform")
    if not isinstance(socket_path,str) or not socket_path:
        raise DispatchError("docker_not_configured")
    try:
        resolved=Path(socket_path).resolve(strict=True)
        socket_stat=resolved.stat()
        home=Path.home().resolve(strict=True)
        if (not resolved.is_socket() or os.path.commonpath((str(resolved),str(home)))!=str(home)
                or socket_stat.st_uid!=os.getuid()):
            raise DispatchError("docker_socket_not_rootless")
    except (OSError,ValueError):
        raise DispatchError("docker_socket_not_rootless") from None
    code,stdout,_=_run_bounded(["docker","ps","--all","--no-trunc","--format","{{json .}}"],20,
                               env={**os.environ,"DOCKER_HOST":"unix://"+str(resolved)})
    if code:
        raise DispatchError("docker_unavailable")
    rows = []
    for line in stdout.decode("utf-8", "replace").splitlines()[:limit]:
        try:
            row = json.loads(line)
            rows.append({key: row.get(key) for key in ("ID", "Names", "Image", "State", "Status", "Ports")})
        except ValueError:
            continue
    return {"containers": rows, "count": len(rows)}


def _shell(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    user = _dispatch_account()
    if user not in cfg.get("shell_users", []):
        raise DispatchError("unrestricted_identity_not_enabled")
    command = args.get("command")
    timeout = args.get("timeout_seconds", 90)
    if not isinstance(command, str) or not command or len(command) > 32768 or "\x00" in command:
        raise DispatchError("invalid_command")
    if type(timeout) not in (int, float) or not 1 <= timeout <= 300:
        raise DispatchError("invalid_timeout")
    return _execute_command(command,timeout)


def _workspace_module():
    # -I deliberately excludes both the working directory and PYTHONPATH.
    # Load only the root-owned sibling installed with this dispatcher.
    import importlib.util
    import types
    # The forced-command dispatcher is sometimes invoked as a standalone
    # -I script. Preserve the root-owned sibling package namespace so
    # relative imports in the managed Git broker work without PYTHONPATH,
    # a writable working-directory import or a generic shell.
    sibling = Path(__file__).resolve().parent
    package = sys.modules.get("infra_mcp")
    if package is None:
        package = types.ModuleType("infra_mcp")
        package.__path__ = [str(sibling)]
        package.__package__ = "infra_mcp"
        sys.modules["infra_mcp"] = package
    elif str(sibling) not in getattr(package, "__path__", ()):
        raise DispatchError("workspace_package_location_mismatch")
    spec = importlib.util.spec_from_file_location("infra_mcp.workspace", sibling / "workspace.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _workspace_control(args, cfg):
    module = _workspace_module()
    try:
        return module.control(args, cfg)
    except (PermissionError, ValueError) as error:
        code = str(error)
        if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
            raise DispatchError(code) from None
        raise


_OPERATIONS = {
    "probe_host": lambda a, c: {"hostname": socket.gethostname()},
    "read_file": _read_file,
    "list_directory": _list_directory,
    "write_file": _write_file,
    "mkdir": _mkdir,
    "move": _move,
    "delete_file": _delete_file,
    "chmod": _chmod,
    "list_processes": lambda a, c: _processes(a),
    "process_action": _process_action,
    "list_services": _list_services,
    "service_action": _service,
    "service_logs": _service_logs,
    "system_info": lambda a, c: _system_info(),
    "resource_usage": lambda a, c: _resources(),
    "docker_status": _docker_status,
    "run_recipe": _run_configured_recipe,
    "execute": _shell,
    "workspace_control": _workspace_control,
}


def dispatch(request: Any, config: dict[str, Any]) -> dict[str, Any]:
    if type(request) is not dict or set(request) != {"version", "request_id", "operation", "arguments"}:
        raise DispatchError("invalid_request")
    request_id = request["request_id"]
    if request["version"] != PROTOCOL_VERSION or not isinstance(request_id, str) or not _ID.fullmatch(request_id):
        raise DispatchError("invalid_protocol")
    operation, arguments = request["operation"], request["arguments"]
    if not isinstance(operation, str) or operation not in _OPERATIONS or type(arguments) is not dict:
        raise DispatchError("operation_not_allowed")
    user=_dispatch_account()
    if operation in {"write_file","mkdir","move","delete_file","chmod","process_action"}:
        if user not in config.get("admin_users",[]):
            raise DispatchError("admin_identity_not_enabled")
    elif operation=="service_action":
        users=config.get("observe_users",[])+config.get("admin_users",[])
        if arguments.get("action")=="status":
            if user not in users:
                raise DispatchError("observe_identity_not_enabled")
        elif user not in config.get("admin_users",[]):
            raise DispatchError("admin_identity_not_enabled")
    elif operation in {"probe_host","read_file","list_directory","list_processes",
                       "service_logs","list_services","system_info","resource_usage","docker_status"}:
        users=config.get("observe_users",[])+config.get("admin_users",[])
        if user not in users:
            raise DispatchError("observe_identity_not_enabled")
    try:
        result = _OPERATIONS[operation](arguments, config)
        return {"version": PROTOCOL_VERSION, "request_id": request_id, "ok": True, "result": result}
    except DispatchError:
        raise
    except FileNotFoundError:
        raise DispatchError("not_found") from None
    except PermissionError:
        raise DispatchError("operation_denied_by_host") from None
    except TimeoutError:
        raise DispatchError("operation_timeout") from None
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        raise DispatchError("operation_failed") from None


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    request_id = "0" * 32
    try:
        if len(raw) > MAX_REQUEST_BYTES:
            raise DispatchError("request_too_large")
        request = json.loads(raw.decode("utf-8"))
        if isinstance(request, dict) and isinstance(request.get("request_id"), str) and _ID.fullmatch(request["request_id"]):
            request_id = request["request_id"]
        response = dispatch(request, _load_config())
        code = 0
    except (UnicodeDecodeError, json.JSONDecodeError):
        response = {"version": PROTOCOL_VERSION, "request_id": request_id, "ok": False, "error": "invalid_json"}
        code = 2
    except DispatchError as error:
        response = {"version": PROTOCOL_VERSION, "request_id": request_id, "ok": False, "error": error.code}
        code = 2
    encoded = json.dumps(response, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(encoded) > MAX_RESPONSE_BYTES:
        encoded = json.dumps({"version": PROTOCOL_VERSION, "request_id": request_id,
                              "ok": False, "error": "response_too_large"}, separators=(",", ":")).encode()
        code = 2
    sys.stdout.buffer.write(encoded + b"\n")
    sys.stdout.buffer.flush()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
