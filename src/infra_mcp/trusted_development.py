"""Owner-provisioned standing authorizations; never a general host grant."""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import time

from .policy import Action


def protected_bytes(path: Path, *, owner: int = 0, limit: int = 262144) -> bytes:
    """POSIX only. Require trusted ancestors as well as a no-follow regular file."""
    if os.name != "posix" or not path.is_absolute():
        raise PermissionError("absolute_posix_protected_path_required")
    for parent in reversed(path.parents):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner
                or info.st_mode & 0o022):
            raise PermissionError("untrusted_policy_parent")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or info.st_mode & 0o022 or info.st_size > limit):
            raise PermissionError("untrusted_policy_file")
        data = os.read(fd, limit + 1)
        if len(data) > limit:
            raise ValueError("policy_too_large")
        return data
    finally:
        os.close(fd)


def host_fingerprint(host) -> str:
    data = asdict(host)
    # Preserve existing signed policies when the optional audit identity is absent.
    if data.get("audit_ssh_user") is None:
        data.pop("audit_ssh_user", None)
    if data.get("scoped_admin_enabled") is False:
        data.pop("scoped_admin_enabled", None)
    return hashlib.sha256(json.dumps(data, sort_keys=True,
        separators=(",", ":")).encode()).hexdigest()


class TrustedDevelopment:
    def __init__(self, path: Path):
        self.path = path

    def authorize(self, principal, host, workspace, action, *, operation=None):
        # Loading every time makes replacement/removal/revocation immediate,
        # including lease renewals. Invalid policy must never retain old rights.
        policy = json.loads(protected_bytes(self.path))
        if (set(policy) != {"schema", "authorizations"}
                or policy["schema"] != "infra-mcp-trusted-development-v1"
                or type(policy["authorizations"]) is not list):
            raise ValueError("invalid_development_policy")
        if (not principal or not host.workspace_only or workspace != host.id
                or action not in {Action.READ, Action.RECIPE}):
            return False, "outside_trusted_development_scope"
        # Validate the entire policy before granting anything. A matching early
        # entry must not hide a malformed later entry.
        for entry in policy["authorizations"]:
            if (type(entry) is not dict or set(entry) != {
                    "id", "principal", "host", "workspace", "host_sha256",
                    "not_before", "expires", "enabled", "operations"}
                    or any(type(entry[name]) is not str or not entry[name]
                           for name in ("id", "principal", "host", "workspace", "host_sha256"))
                    or not re.fullmatch(r"[0-9a-f]{64}", entry["host_sha256"])
                    or type(entry["operations"]) is not list or not entry["operations"]
                    or any(type(op) is not str or not (
                        op in {"discover", "describe", "list", "read", "search",
                               "git_status", "git_diff", "git_head", "write", "replace",
                               "git_sync", "clone_from_sync", "export",
                               "editable_status"}
                        or re.fullmatch(r"recipe:[a-z][a-z0-9_-]{0,63}", op)
                        or re.fullmatch(r"pinned_recipe:[a-z][a-z0-9_-]{0,63}", op))
                           for op in entry["operations"])
                    or type(entry["enabled"]) is not bool
                    or type(entry["not_before"]) is not int
                    or type(entry["expires"]) is not int
                    or not 0 < entry["expires"] - entry["not_before"] <= 90 * 86400):
                raise ValueError("invalid_development_authorization")
        for entry in policy["authorizations"]:
            if (entry["enabled"] and entry["principal"] == principal
                    and entry["host"] == host.id and entry["workspace"] == workspace
                    and entry["host_sha256"] == host_fingerprint(host)
                    and entry["not_before"] <= time.time() < entry["expires"]
                    and operation in entry["operations"]):
                return True, "trusted_development:" + str(entry["id"])
        return False, "no_trusted_development_authorization"
