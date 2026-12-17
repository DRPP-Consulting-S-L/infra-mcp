"""Owner-run, transactional installation of a reviewed Infra MCP agent bundle.

The same installer operates on Windows, Linux and macOS. Accounts, public SSH
keys and a pinned Python package must exist first. It never downloads code,
accepts passwords, adds an unapproved SSH identity, or silently restarts sshd.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys


class InstallError(ValueError):
    pass


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(path: Path, limit: int = 256 * 1024) -> bytes:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise InstallError("unsafe_install_source")
    return path.read_bytes()


def _privileged() -> None:
    if os.name == "nt":
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise InstallError("owner_admin_required")
    elif os.geteuid() != 0:
        raise InstallError("owner_root_required")


def _trusted_destination(path: Path, existing: bool = True) -> None:
    if not path.is_absolute() or path.is_symlink() or not path.parent.is_dir():
        raise InstallError("invalid_destination")
    if existing and not path.is_file():
        raise InstallError("missing_existing_destination")
    if path.exists() and path.is_symlink():
        raise InstallError("invalid_destination")
    if os.name != "nt":
        parent = path.parent.stat()
        if parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) & 0o022:
            raise InstallError("untrusted_destination_parent")
        if path.exists() and path.stat().st_uid != 0:
            raise InstallError("untrusted_destination_owner")


def _atomic(path: Path, data: bytes, mode: int, uid: int | None = None,
            gid: int | None = None) -> None:
    tmp = path.with_name(".infra-mcp-install-" + secrets.token_hex(12))
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        if os.name != "nt":
            os.fchmod(fd, mode)
            if uid is not None:
                os.fchown(fd, uid, gid)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        if os.name == "nt":
            _windows_acl(path)
    finally:
        tmp.unlink(missing_ok=True)


def _windows_acl(path: Path) -> None:
    # Language-neutral SID identifiers, no ACL inheritance from a user directory.
    cmd = ["icacls", str(path), "/inheritance:r", "/grant:r",
           "*S-1-5-18:(F)", "*S-1-5-32-544:(F)"]
    subprocess.run(cmd, check=True, timeout=25,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _check_users(users: list[str]) -> None:
    if not users:
        raise InstallError("missing_agent_accounts")
    for user in users:
        if os.name == "nt":
            result = subprocess.run(["net", "user", user], capture_output=True, timeout=10)
            if result.returncode != 0:
                raise InstallError("agent_account_missing")
        else:
            import pwd
            try:
                pwd.getpwnam(user)
            except KeyError:
                raise InstallError("agent_account_missing") from None


def _sshd_bin(exe: str) -> str:
    if not exe or "\x00" in exe:
        raise InstallError("invalid_sshd_binary")
    p = Path(exe)
    if not p.is_absolute() or p.is_symlink() or not p.is_file():
        raise InstallError("invalid_sshd_binary")
    return str(p)


def _check_sshd(binary: str, config: Path, roles: tuple[str, ...] = ()) -> None:
    result = subprocess.run([binary, "-t", "-f", str(config)],
                            timeout=25, capture_output=True, check=False)
    if result.returncode != 0:
        raise InstallError("sshd_configuration_rejected")
    # The Match block may parse yet be shadowed by earlier first-match options.
    # Validate the actual ForceCommand for each role, not just syntax.
    for username in roles:
        effective = subprocess.run(
            [binary, "-T", "-f", str(config), "-C",
             "user=" + username + ",host=localhost,addr=127.0.0.1"],
            timeout=25, capture_output=True, check=False)
        if effective.returncode != 0:
            raise InstallError("sshd_effective_policy_unavailable")
        lines = effective.stdout.decode("utf-8", "replace").splitlines()
        command = next((line for line in lines
                        if line.lower().startswith("forcecommand ")), "")
        if "infra_mcp.agent serve" not in command:
            raise InstallError("agent_forcecommand_not_effective")


def _reload() -> None:
    if os.name == "nt":
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive",
                "-Command", "Restart-Service -Name sshd -ErrorAction Stop"]
        subprocess.run(argv, check=True, timeout=45)
    elif sys.platform == "darwin":
        subprocess.run(["launchctl", "kickstart", "-k", "system/com.openssh.sshd"],
                       check=True, timeout=45)
    else:
        attempts = [["systemctl", "reload", "ssh"],
                    ["systemctl", "reload", "sshd"]]
        for argv in attempts:
            if subprocess.run(argv, check=False, timeout=30,
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0:
                break
        else:
            raise InstallError("sshd_reload_failed")


def _bundle(root: Path, config: Path) -> tuple[bytes, bytes, dict]:
    if not root.is_dir() or root.is_symlink():
        raise InstallError("invalid_install_bundle")
    dispatcher = _read(root / "dispatcher.json")
    snippet = _read(root / "sshd-match.conf")
    host = json.loads(_read(root / "gateway-host.json"))
    if type(host) is not dict or type(host.get("id")) is not str:
        raise InstallError("invalid_install_host")
    from .hosts import parse_inventory
    try:
        parsed = parse_inventory(json.dumps({"hosts": [host]}))
    except (ValueError, TypeError, KeyError):
        raise InstallError("invalid_install_host") from None
    if set(parsed) != {host["id"]}:
        raise InstallError("invalid_install_host")
    doc = json.loads(dispatcher)
    if (type(doc) is not dict or set(doc.get("shell_users", [])) &
            set(doc.get("admin_users", [])) or
            set(doc.get("observe_users", [])) &
            set(doc.get("admin_users", [])) or
            set(doc.get("shell_users", [])) &
            set(doc.get("observe_users", []))):
        raise InstallError("invalid_install_roles")
    roles = [v for key in ("ssh_user", "admin_ssh_user", "unrestricted_ssh_user")
             if (v := host.get(key)) is not None]
    if (doc.get("observe_users") != [host.get("ssh_user")]
            or doc.get("admin_users") != ([host["admin_ssh_user"]]
                                        if "admin_ssh_user" in host else [])
            or doc.get("shell_users") != ([host["unrestricted_ssh_user"]]
                                        if "unrestricted_ssh_user" in host else [])):
        raise InstallError("install_role_mismatch")
    _check_users(roles)
    for role in roles:
        if ("Match User " + role).encode() not in snippet:
            raise InstallError("install_sshd_role_mismatch")
    # Prevent accidentally activating a different dispatcher than generated.
    if (b"--config " in snippet and str(config).encode() not in snippet):
        raise InstallError("install_config_path_mismatch")
    if len(snippet) > 16000 or b"\x00" in snippet:
        raise InstallError("invalid_install_sshd_block")
    return dispatcher, snippet, host


def _snapshot(path: Path, directory: Path, name: str) -> dict:
    if path.exists():
        data = _read(path, limit=2 * 1024 * 1024)
        info = path.stat()
        (directory / name).write_bytes(data)
        (directory / name).chmod(0o600)
        return {"existed": True, "sha256": _sha(data),
                "mode": stat.S_IMODE(info.st_mode), "uid": getattr(info, "st_uid", None),
                "gid": getattr(info, "st_gid", None)}
    return {"existed": False, "sha256": None, "mode": 0o600, "uid": None, "gid": None}


def _restore(path: Path, directory: Path, name: str, old: dict) -> None:
    if old["existed"]:
        _atomic(path, _read(directory / name, 2 * 1024 * 1024),
                old["mode"], old["uid"], old["gid"])
    elif path.exists():
        path.unlink()


def _validate_checkpoint_directory(checkpoints: Path) -> None:
    """Preserve the owner-only checkpoint boundary, also for existing directories."""
    if checkpoints.is_symlink():
        raise InstallError("untrusted_checkpoint_directory")
    if os.name != "nt":
        info = checkpoints.stat()
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
            raise InstallError("untrusted_checkpoint_directory")


def install(bundle: Path, config: Path, sshd_config: Path, sshd: str,
            checkpoints: Path, *, activate: bool = False,
            expected_config_sha256: str | None = None) -> dict:
    _privileged()
    _trusted_destination(config, existing=False)
    _trusted_destination(sshd_config)
    _trusted_destination(checkpoints, existing=False) if checkpoints.exists() else None
    if not checkpoints.exists():
        _trusted_destination(checkpoints, existing=False)
        checkpoints.mkdir(mode=0o700)
    _validate_checkpoint_directory(checkpoints)
    binary = _sshd_bin(sshd)
    dispatcher, snippet, host = _bundle(bundle, config)
    current = _read(config) if config.exists() else None
    if current is not None:
        if expected_config_sha256 is None or _sha(current) != expected_config_sha256:
            raise InstallError("existing_config_requires_expected_sha256")
    sshd_before = _read(sshd_config, limit=2 * 1024 * 1024)
    marker = "# BEGIN INFRA-MCP-AGENT " + host["id"]
    if marker.encode() in sshd_before:
        raise InstallError("existing_agent_match_block")
    if not sshd_before.endswith(b"\n"):
        sshd_before += b"\n"
    after_sshd = (sshd_before + ("\n" + marker + "\n").encode() + snippet
                  + ("# END INFRA-MCP-AGENT " + host["id"] + "\n").encode())
    checkpoint = checkpoints / ("agent-" + secrets.token_hex(10))
    checkpoint.mkdir(mode=0o700)
    old_config = _snapshot(config, checkpoint, "dispatcher.before")
    old_sshd = _snapshot(sshd_config, checkpoint, "sshd.before")
    snapshot = {"schema": "infra-mcp-agent-install-v1", "host_id": host["id"],
                "config": str(config), "sshd": str(sshd_config), "sshd_binary": binary,
                "old_config": old_config, "old_sshd": old_sshd,
                "new_config_sha256": _sha(dispatcher),
                "new_sshd_sha256": _sha(after_sshd), "activated": activate}
    (checkpoint / "receipt.json").write_text(json.dumps(snapshot, sort_keys=True))
    (checkpoint / "receipt.json").chmod(0o600)
    applied_config = False
    applied_sshd = False
    try:
        old_info = config.stat() if config.exists() else None
        applied_config = True
        _atomic(config, dispatcher, stat.S_IMODE(old_info.st_mode) if old_info else 0o600,
                getattr(old_info, "st_uid", None), getattr(old_info, "st_gid", None))
        info = sshd_config.stat()
        applied_sshd = True
        _atomic(sshd_config, after_sshd, stat.S_IMODE(info.st_mode),
                getattr(info, "st_uid", None), getattr(info, "st_gid", None))
        _check_sshd(binary, sshd_config,
                    tuple(host[key] for key in (
                        "ssh_user", "admin_ssh_user", "unrestricted_ssh_user")
                        if key in host))
        if activate:
            _reload()
    except BaseException:
        # A failed atomic ACL adjustment may occur *after* os.replace.
        # Restore only bytes we installed, and refuse to clobber drift.
        if applied_sshd:
            current_sshd = _read(sshd_config, 2 * 1024 * 1024)
            if _sha(current_sshd) == _sha(after_sshd):
                _restore(sshd_config, checkpoint, "sshd.before", old_sshd)
            elif _sha(current_sshd) != old_sshd["sha256"]:
                raise InstallError("sshd_drift_during_failed_install")
        if applied_config:
            if config.exists() and _sha(_read(config)) == _sha(dispatcher):
                _restore(config, checkpoint, "dispatcher.before", old_config)
            elif config.exists() and _sha(_read(config)) != old_config["sha256"]:
                raise InstallError("dispatcher_drift_during_failed_install")
        if applied_sshd:
            _check_sshd(binary, sshd_config)
            if activate:
                _reload()
        raise
    return {"installed": True, "host_id": host["id"],
            "checkpoint": str(checkpoint), "activated": activate,
            "dispatcher_sha256": _sha(dispatcher),
            "sshd_sha256": _sha(after_sshd)}


def rollback(checkpoint: Path, *, activate: bool = False) -> dict:
    _privileged()
    _trusted_destination(checkpoint / "receipt.json")
    receipt = json.loads(_read(checkpoint / "receipt.json"))
    if receipt.get("schema") != "infra-mcp-agent-install-v1":
        raise InstallError("invalid_rollback_receipt")
    config, sshd = Path(receipt["config"]), Path(receipt["sshd"])
    _trusted_destination(config)
    _trusted_destination(sshd)
    if (_sha(_read(config)) != receipt["new_config_sha256"] or
            _sha(_read(sshd, 2 * 1024 * 1024)) != receipt["new_sshd_sha256"]):
        raise InstallError("installed_files_changed_since_checkpoint")
    _restore(config, checkpoint, "dispatcher.before", receipt["old_config"])
    _restore(sshd, checkpoint, "sshd.before", receipt["old_sshd"])
    _check_sshd(_sshd_bin(receipt["sshd_binary"]), sshd)
    if activate:
        _reload()
    return {"rolled_back": True, "checkpoint": str(checkpoint), "activated": activate}
