"""Validated inventory for Windows, Linux and macOS hosts. No credentials are stored here."""

import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

_VALID_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
_VALID_ADDRESS = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}\Z")
_VALID_ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")


class Platform(str, Enum):
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"


@dataclass(frozen=True, slots=True)
class Host:
    id: str
    platform: Platform
    ssh_host: str
    ssh_port: int = 22
    ssh_user: str | None = None
    admin_ssh_user: str | None = None
    admin_exec_ssh_user: str | None = None
    unrestricted_ssh_user: str | None = None
    development_ssh_user: str | None = None
    repair_ssh_user: str | None = None
    workspace_only: bool = False
    audit_ssh_user: str | None = None
    scoped_admin_enabled: bool = False
    fixed_observe_ssh_host: str | None = None
    execution_policy: str = "legacy"

    def __post_init__(self) -> None:
        if self.execution_policy not in ("legacy", "universal"):
            raise ValueError("invalid_execution_policy")
        if type(self.workspace_only) is not bool:
            raise ValueError("workspace_only must be a boolean")
        if type(self.scoped_admin_enabled) is not bool:
            raise ValueError("scoped_admin_enabled must be a boolean")
        if self.workspace_only and (self.platform is not Platform.LINUX
                                   or not self.development_ssh_user
                                   or self.admin_ssh_user
                                   or self.admin_exec_ssh_user
                                   or self.unrestricted_ssh_user or self.repair_ssh_user
                                   or self.audit_ssh_user):
            raise ValueError("Workspace-only host requires Linux non-admin development identity")
        if not isinstance(self.id, str) or not _VALID_ID.fullmatch(self.id):
            raise ValueError("Invalid host id")
        if not isinstance(self.platform, Platform):
            raise TypeError("Invalid platform")
        if self.audit_ssh_user and self.platform is not Platform.LINUX:
            raise ValueError("Audit SSH identity requires Linux")
        if not isinstance(self.ssh_host, str) or not _VALID_ADDRESS.fullmatch(self.ssh_host):
            raise ValueError("Invalid SSH address")
        if self.fixed_observe_ssh_host is not None and (
            not isinstance(self.fixed_observe_ssh_host, str)
            or not _VALID_ADDRESS.fullmatch(self.fixed_observe_ssh_host)
        ):
            raise ValueError("Invalid fixed observer endpoint")
        if type(self.ssh_port) is not int or not 1 <= self.ssh_port <= 65535:
            raise ValueError("Invalid SSH port")
        for account in (self.ssh_user,self.admin_ssh_user,self.admin_exec_ssh_user,self.unrestricted_ssh_user,
                        self.development_ssh_user,self.repair_ssh_user,self.audit_ssh_user):
            if account is not None and (
                not isinstance(account, str) or not _VALID_ACCOUNT.fullmatch(account)
            ):
                raise ValueError("Invalid SSH account")
        identities=[x for x in (self.ssh_user,self.admin_ssh_user,self.admin_exec_ssh_user,self.unrestricted_ssh_user,
                                self.development_ssh_user,self.repair_ssh_user,self.audit_ssh_user) if x]
        if len(identities)!=len(set(identities)):
            raise ValueError("Privileged SSH identities must be distinct")
        if self.scoped_admin_enabled and not self.scoped_admin_available:
            raise ValueError("Scoped admin requires separate Linux observe/admin identities without other privileged profiles")

    @property
    def scoped_admin_available(self) -> bool:
        return (self.scoped_admin_enabled and self.platform is Platform.LINUX and not self.workspace_only
                and bool(self.ssh_user and self.admin_ssh_user)
                and not self.unrestricted_ssh_user and not self.development_ssh_user
                and not self.admin_exec_ssh_user and not self.repair_ssh_user)


def parse_inventory(raw: str) -> dict[str, Host]:
    payload = json.loads(raw)
    if type(payload) is not dict or set(payload) != {"hosts"}:
        raise ValueError("Inventory requires only a hosts array")
    if type(payload["hosts"]) is not list:
        raise ValueError("Invalid hosts array")
    hosts: dict[str, Host] = {}
    for entry in payload["hosts"]:
        if type(entry) is not dict or not {"id", "platform", "ssh_host"} <= set(entry):
            raise ValueError("Invalid host entry")
        if set(entry) - {"id", "platform", "ssh_host", "ssh_port", "ssh_user",
                         "admin_ssh_user","admin_exec_ssh_user","unrestricted_ssh_user","development_ssh_user",
                         "repair_ssh_user", "workspace_only", "audit_ssh_user", "scoped_admin_enabled",
                         "fixed_observe_ssh_host", "execution_policy"}:
            raise ValueError("Unsupported host field; do not store secrets")
        host = Host(
            id=entry["id"],
            platform=Platform(entry["platform"]),
            ssh_host=entry["ssh_host"],
            ssh_port=entry.get("ssh_port", 22),
            ssh_user=entry.get("ssh_user"),
            admin_ssh_user=entry.get("admin_ssh_user"),
            admin_exec_ssh_user=entry.get("admin_exec_ssh_user"),
            unrestricted_ssh_user=entry.get("unrestricted_ssh_user"),
            development_ssh_user=entry.get("development_ssh_user"),
            repair_ssh_user=entry.get("repair_ssh_user"),
            workspace_only=entry.get("workspace_only",False),
            audit_ssh_user=entry.get("audit_ssh_user"),
            scoped_admin_enabled=entry.get("scoped_admin_enabled",False),
            fixed_observe_ssh_host=entry.get("fixed_observe_ssh_host"),
            execution_policy=entry.get("execution_policy", "legacy"),
        )
        if host.id in hosts:
            raise ValueError("Duplicate host id")
        hosts[host.id] = host
    return hosts


def load_inventory(path: Path) -> dict[str, Host]:
    return parse_inventory(path.read_text(encoding="utf-8"))
