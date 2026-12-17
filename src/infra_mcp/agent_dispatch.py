"""Universal SSH agent extension: terminal, transfers, files and services."""
from __future__ import annotations

import json
import os
import platform
import re
import sys
from typing import Any

from . import agent_log_exports, transfer_chunks
from . import remote_dispatch as _legacy
from .remote_dispatch import DispatchError

PROTOCOL_VERSION = _legacy.PROTOCOL_VERSION
MAX_REQUEST_BYTES = _legacy.MAX_REQUEST_BYTES
MAX_RESPONSE_BYTES = _legacy.MAX_RESPONSE_BYTES
MAX_FILE_BYTES = _legacy.MAX_FILE_BYTES
MAX_READ_BYTES = _legacy.MAX_READ_BYTES
_ID = _legacy._ID
_SERVICE = _legacy._SERVICE
_dispatch_account = _legacy._dispatch_account
_run_bounded = _legacy._run_bounded
_path = _legacy._path
_file_lock = _legacy._file_lock
_load_config = _legacy._load_config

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
    elif sys.platform == "darwin":
        # launchctl uses a domain; root targets system, users their GUI domain.
        target = ("system/" + name if os.geteuid() == 0
                  else "gui/" + str(os.getuid()) + "/" + name)
        if action == "status":
            argv = ["launchctl", "print", target]
        elif action == "restart":
            argv = ["launchctl", "kickstart", "-k", target]
        elif action == "start":
            argv = ["launchctl", "kickstart", target]
        else:
            argv = ["launchctl", "stop", name]
        code,stdout,_=_run_bounded(argv,30)
    else:
        verb = "is-active" if action == "status" else action
        code,stdout,_=_run_bounded(["systemctl",verb,"--",name],30)
    text = stdout.decode("utf-8", "replace")[:8192]
    state = text.strip().lower() if action == "status" else None
    # systemctl uses status 3 for an inactive/failed unit. Reporting this as an
    # RPC execution error incorrectly hides a perfectly valid service state.
    # Keep a separate system exit code for diagnostics and accurate state.
    success = code == 0 or (action == "status" and code == 3
                            and state in {"inactive", "failed"})
    return {"exit_code": 0 if success else code,
            "system_exit_code": code, "state": state,
            "stdout": text, "stderr": "" if success else "service_operation_failed"}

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
    elif sys.platform == "darwin":
        code,stdout,_=_run_bounded(["log", "show", "--last", "10m", "--style",
                                   "compact", "--predicate", 'process == "' + name + '"'],
                                  30)
    else:
        # Never add the universal SSH observer to the systemd-journal group:
        # that would disclose logs for all system services. Root can instead
        # export bounded, sanitized snapshots of specifically allowlisted units.
        snapshot = agent_log_exports.read(name, cfg)
        return {"exit_code": 0, "output": snapshot.get("output", ""),
                "available": snapshot["available"],
                "source": snapshot.get("source", "root_export_allowlisted"),
                "reason": snapshot.get("reason"),
                "age_seconds": snapshot.get("age_seconds")}
    return {"exit_code": code, "available": code == 0,
            "reason": None if code == 0 else "service_logs_unavailable",
            "output": stdout.decode("utf-8", "replace")[:65536]}

def _execute_command(command: str, timeout: float) -> dict[str, Any]:
    """One-shot Windows/POSIX command with bounded output and group termination.

    The dedicated, owner-provisioned SSH OS identity supplies privileges.
    Neither this function nor the gateway grants implicit root access.
    """
    import signal
    import subprocess
    import threading

    shell = (["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command]
             if os.name == "nt" else ["/bin/sh", "-lc", command])
    kwargs = ({"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
              if os.name == "nt" else {"start_new_session": True})
    try:
        proc = subprocess.Popen(shell, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    except OSError:
        raise DispatchError("command_executor_unavailable") from None
    # Keep the complete JSON result below the SSH response limit.
    limit = MAX_RESPONSE_BYTES // 4
    captured = {"stdout": bytearray(), "stderr": bytearray()}
    truncated = {"stdout": False, "stderr": False}

    def drain(pipe, name):
        while True:
            chunk = pipe.read(4096)
            if not chunk:
                break
            remaining = max(0, limit - len(captured[name]))
            captured[name].extend(chunk[:remaining])
            if len(chunk) > remaining:
                truncated[name] = True

    workers = [threading.Thread(target=drain, args=(proc.stdout, "stdout"), daemon=True),
               threading.Thread(target=drain, args=(proc.stderr, "stderr"), daemon=True)]
    for worker in workers:
        worker.start()
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            try:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               check=False, timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        for worker in workers:
            worker.join(timeout=2)
        raise DispatchError("operation_timeout_remote_state_unknown") from None
    for worker in workers:
        worker.join(timeout=2)
    return {"exit_code": code,
            "stdout": captured["stdout"].decode("utf-8", "replace"),
            "stderr": captured["stderr"].decode("utf-8", "replace"),
            "stdout_truncated": truncated["stdout"],
            "stderr_truncated": truncated["stderr"]}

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

def _capabilities(args: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Describe the caller's actual SSH role, never another account's grants."""
    if args:
        raise DispatchError("capabilities_takes_no_arguments")
    account = _dispatch_account()
    observer = account in cfg.get("observe_users", [])
    admin = account in cfg.get("admin_users", [])
    unrestricted = account in cfg.get("shell_users", [])
    managed = account in cfg.get("managed_users", [])
    if not (observer or admin or unrestricted or managed):
        raise DispatchError("identity_not_enabled")
    system = platform.system().lower()
    name = {"darwin": "macos", "windows": "windows", "linux": "linux"}.get(system, system)
    return {
        "schema": "infra-mcp-agent-capabilities-v1",
        "platform": name, "protocol_version": PROTOCOL_VERSION,
        "role": ("unrestricted" if unrestricted else "admin" if admin
                 else "managed" if managed else "observe"),
        "read": observer or admin,
        "write": admin and bool(cfg.get("write_roots")),
        "execute": unrestricted,
        "one_shot_command": True, "interactive_terminal": unrestricted,
        "terminal_backend": "powershell_pipes" if os.name == "nt" else "pty",
        "max_write_bytes": MAX_FILE_BYTES, "max_read_bytes": MAX_READ_BYTES,
        "max_command_seconds": 300,
    }

def _transfer_operation(operation: str, args: dict[str, Any], cfg: dict[str, Any]) -> dict:
    """Execute resumable bounded chunks under the same role and path policy as files."""

    write = operation.startswith("transfer_upload_")
    roots = cfg.get("write_roots" if write else "read_roots", [])
    path = _path(args, "path", roots)
    values = {key: value for key, value in args.items() if key != "path"}
    try:
        if write:
            with _file_lock(path):
                return transfer_chunks.dispatch(operation, path, values)
        return transfer_chunks.dispatch(operation, path, values)
    except transfer_chunks.TransferError as exc:
        code = str(exc)
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,100}", code):
            code = "transfer_operation_failed"
        raise DispatchError(code) from None

def _terminal_operation(operation: str, args: dict[str, Any], cfg: dict[str, Any]) -> dict:
    """Use one authenticated, OS-user-local broker per effective SSH identity."""
    from . import agent_sessions

    if _dispatch_account() not in cfg.get("shell_users", []):
        raise DispatchError("unrestricted_identity_not_enabled")
    if operation not in {"open", "input", "read", "resize", "close"}:
        raise DispatchError("invalid_terminal_operation")
    try:
        return agent_sessions.request(operation, args)
    except agent_sessions.SessionError as exc:
        code = str(exc)
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,100}", code):
            code = "terminal_operation_failed"
        raise DispatchError(code) from None

# The protected legacy dispatcher remains unchanged and contains none of
# the portable terminal or chunk-transfer operations.
_OPERATIONS = dict(_legacy._OPERATIONS)
_OPERATIONS.update({
    "service_action": _service,
    "service_logs": _service_logs,
    "execute": _shell,
    "capabilities": _capabilities,
    "terminal_open": lambda a,c: _terminal_operation("open",a,c),
    "terminal_input": lambda a,c: _terminal_operation("input",a,c),
    "terminal_read": lambda a,c: _terminal_operation("read",a,c),
    "terminal_resize": lambda a,c: _terminal_operation("resize",a,c),
    "terminal_close": lambda a,c: _terminal_operation("close",a,c),
    "transfer_upload_begin": lambda a,c: _transfer_operation("transfer_upload_begin",a,c),
    "transfer_upload_status": lambda a,c: _transfer_operation("transfer_upload_status",a,c),
    "transfer_upload_chunk": lambda a,c: _transfer_operation("transfer_upload_chunk",a,c),
    "transfer_upload_commit": lambda a,c: _transfer_operation("transfer_upload_commit",a,c),
    "transfer_upload_cancel": lambda a,c: _transfer_operation("transfer_upload_cancel",a,c),
    "transfer_download_info": lambda a,c: _transfer_operation("transfer_download_info",a,c),
    "transfer_download_chunk": lambda a,c: _transfer_operation("transfer_download_chunk",a,c),
})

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
    if operation in {"write_file","mkdir","move","delete_file","chmod","process_action",
                     "transfer_upload_begin","transfer_upload_status","transfer_upload_chunk",
                     "transfer_upload_commit","transfer_upload_cancel"}:
        if user not in config.get("admin_users",[]):
            raise DispatchError("admin_identity_not_enabled")
    elif operation.startswith("terminal_"):
        if user not in config.get("shell_users", []):
            raise DispatchError("unrestricted_identity_not_enabled")
    elif operation=="service_action":
        users=config.get("observe_users",[])+config.get("admin_users",[])
        if arguments.get("action")=="status":
            if user not in users:
                raise DispatchError("observe_identity_not_enabled")
        elif user not in config.get("admin_users",[]):
            raise DispatchError("admin_identity_not_enabled")
    elif operation == "capabilities":
        users = (config.get("observe_users", []) + config.get("admin_users", [])
                 + config.get("managed_users", []) + config.get("shell_users", []))
        if user not in users:
            raise DispatchError("identity_not_enabled")
    elif operation in {"transfer_download_info","transfer_download_chunk",
                       "probe_host","read_file","list_directory","list_processes",
                       "service_logs","list_services","system_info","resource_usage","docker_status",
                       }:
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

