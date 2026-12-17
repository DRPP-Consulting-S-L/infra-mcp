"""Constrained, root-produced journal snapshots for universal observe agents.

The SSH observer never acquires systemd-journal group membership. A separate
owner-approved systemd oneshot exports only dispatcher-allowlisted units.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path("/var/lib/infra-mcp-agent/log-exports")
MAX_UNIT_LINES = 100
MAX_TEXT = 512
MAX_SNAPSHOT_BYTES = 128 * 1024
MAX_AGE = 300
UNIT_NAME = re.compile(r"[A-Za-z0-9_.@-]{1,100}\Z")
SECRETS = (
    re.compile(r"(?i)(bearer\s+)[^\s,;]+"),
    re.compile(r"(?i)((?:password|passwd|token|secret|api[_-]?key|authorization)\s*[:=]\s*)\S+"),
    re.compile(r"(?i)(https?://)[^@\s/]+:[^@\s/]+@"),
)


def sanitize(value: str) -> str:
    """Strip dangerous controls and obvious credentials, then bound the text."""
    value = value.replace("\r", " ").replace("\n", " ")
    value = "".join(char if char.isprintable() else " " for char in value)
    for rule in SECRETS:
        value = rule.sub(r"\1[REDACTED]", value)
    return value[:MAX_TEXT]


def _file(name: str, root: Path) -> Path:
    if not UNIT_NAME.fullmatch(name):
        raise ValueError("invalid_service")
    return root / (name + ".json")


def _bounded_services(config: dict) -> list[str]:
    services = config.get("read_services", [])
    if (type(services) is not list or len(services) > 32
            or any(type(s) is not str or not UNIT_NAME.fullmatch(s) for s in services)):
        raise ValueError("invalid_service_allowlist")
    return sorted(set(services))


def export(config: dict, *, root: Path = ROOT, runner=subprocess.run,
           now: float | None = None, group_id: int | None = None) -> dict:
    """Run from a root-only, fixed systemd service. No caller-controlled command."""
    if os.name != "posix" or os.geteuid() != 0:
        raise PermissionError("owner_root_required")
    if root.is_symlink():
        raise ValueError("log_export_symlink")
    if not root.exists():
        root.mkdir(mode=0o750, parents=True)
    meta = root.stat()
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or
            stat.S_IMODE(meta.st_mode) & 0o007):
        raise PermissionError("log_export_dir_not_trusted")
    if group_id is not None:
        os.chown(root, 0, group_id)
        os.chmod(root, 0o750)
    if now is None:
        now = time.time()
    names = _bounded_services(config)
    receipts = []
    for name in names:
        argv = ["journalctl", "--no-pager", "--quiet", "--unit=" + name,
                "--lines=" + str(MAX_UNIT_LINES), "--output=json",
                "--output-fields=__REALTIME_TIMESTAMP,PRIORITY,MESSAGE"]
        result = runner(argv, capture_output=True, text=True, timeout=20, check=False)
        if result.returncode != 0:
            receipts.append({"unit": name, "exported": False})
            continue
        lines = result.stdout.splitlines()[:MAX_UNIT_LINES]
        events = []
        for line in lines:
            if len(line) > 16_384:
                continue
            try:
                entry = json.loads(line)
            except (ValueError, TypeError):
                continue
            if not isinstance(entry, dict):
                continue
            events.append({
                "timestamp": str(entry.get("__REALTIME_TIMESTAMP", ""))[:32],
                "priority": str(entry.get("PRIORITY", ""))[:2],
                "message": sanitize(str(entry.get("MESSAGE", ""))),
            })
        document = {"schema": "infra-mcp-service-log-export-v1",
                    "service": name, "generated_unix": now, "entries": events}
        payload = (json.dumps(document, separators=(",", ":"), ensure_ascii=True) + "\n").encode()
        if len(payload) > MAX_SNAPSHOT_BYTES:
            raise ValueError("log_snapshot_too_large")
        path = _file(name, root)
        if path.is_symlink():
            raise ValueError("log_snapshot_symlink")
        fd, temp = tempfile.mkstemp(prefix=".infra-mcp-log-", dir=str(root))
        try:
            if group_id is not None:
                os.fchown(fd, 0, group_id)
            os.fchmod(fd, 0o640)
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
        receipts.append({"unit": name, "exported": True,
                         "entries": len(events), "sha256": hashlib.sha256(payload).hexdigest()})
    return {"schema": "infra-mcp-service-log-export-receipt-v1",
            "units": receipts, "generated_unix": now}


def read(name: str, config: dict, *, root: Path = ROOT,
         now: float | None = None) -> dict:
    """Observer reads only pinned service snapshots, never journal files."""
    if name not in _bounded_services(config):
        raise ValueError("service_not_approved")
    path = _file(name, root)
    try:
        if path.is_symlink():
            return {"available": False, "reason": "snapshot_untrusted"}
        meta = path.stat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
                or stat.S_IMODE(meta.st_mode) & 0o007
                or meta.st_size > MAX_SNAPSHOT_BYTES):
            return {"available": False, "reason": "snapshot_untrusted"}
        document = json.loads(path.read_bytes())
    except (OSError, ValueError, TypeError):
        return {"available": False, "reason": "snapshot_unavailable"}
    if (type(document) is not dict or document.get("schema") != "infra-mcp-service-log-export-v1"
            or document.get("service") != name or type(document.get("entries")) is not list
            or type(document.get("generated_unix")) not in (int, float)):
        return {"available": False, "reason": "snapshot_invalid"}
    if now is None:
        now = time.time()
    age = now - document["generated_unix"]
    if age < -30 or age > MAX_AGE:
        return {"available": False, "reason": "snapshot_stale"}
    output = "\n".join(
        str(row.get("message", ""))[:MAX_TEXT] for row in document["entries"]
        if type(row) is dict
    )[:65536]
    return {"available": True, "source": "root_export_allowlisted",
            "age_seconds": round(age), "exit_code": 0, "output": output}


def main() -> int:
    import argparse
    import grp
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/etc/infra-mcp-agent/dispatcher.json")
    parser.add_argument("--group", default="infra-mcp-agent7")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("owner_root_required")
    path = Path(args.config)
    info = path.stat()
    if path.is_symlink() or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
        raise SystemExit("untrusted_dispatcher_config")
    cfg = json.loads(path.read_text())
    receipt = export(cfg, group_id=grp.getgrnam(args.group).gr_gid)
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
