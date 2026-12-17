"""Declarative host enrollment shared by Windows, Linux and macOS.

This renderer does not install keys, alter sshd or grant privileges.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re

from .hosts import Host, Platform

_SCHEMA = "infra-mcp-agent-profile-v1"
_FIELDS = {
    "schema", "host_id", "platform", "ssh_host", "ssh_port",
    "observe_user", "admin_user", "unrestricted_user",
    "read_roots", "write_roots", "read_services", "admin_services",
}


def _tuple(values) -> tuple[str, ...]:
    if type(values) is not list or len(values) > 32 or any(
            type(item) is not str or not item or len(item) > 1024 for item in values):
        raise ValueError("invalid_profile_collection")
    if len(values) != len(set(values)):
        raise ValueError("duplicate_profile_values")
    return tuple(values)


@dataclass(frozen=True, slots=True)
class AgentProfile:
    host_id: str
    platform: Platform
    ssh_host: str
    ssh_port: int
    observe_user: str
    admin_user: str | None
    unrestricted_user: str | None
    read_roots: tuple[str, ...]
    write_roots: tuple[str, ...]
    read_services: tuple[str, ...]
    admin_services: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: dict) -> "AgentProfile":
        if type(value) is not dict or set(value) - _FIELDS or value.get("schema") != _SCHEMA:
            raise ValueError("invalid_agent_profile_schema")
        try:
            item = cls(
                host_id=value["host_id"], platform=Platform(value["platform"]),
                ssh_host=value["ssh_host"], ssh_port=value.get("ssh_port", 22),
                observe_user=value["observe_user"],
                admin_user=value.get("admin_user"),
                unrestricted_user=value.get("unrestricted_user"),
                read_roots=_tuple(value.get("read_roots", [])),
                write_roots=_tuple(value.get("write_roots", [])),
                read_services=_tuple(value.get("read_services", [])),
                admin_services=_tuple(value.get("admin_services", [])),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("invalid_agent_profile") from exc
        Host(item.host_id, item.platform, item.ssh_host, item.ssh_port,
             ssh_user=item.observe_user, admin_ssh_user=item.admin_user,
             unrestricted_ssh_user=item.unrestricted_user)
        if not item.read_roots:
            raise ValueError("read_roots_required")
        if item.write_roots and not item.admin_user:
            raise ValueError("write_roots_require_admin_identity")
        if item.admin_services and not item.admin_user:
            raise ValueError("admin_services_require_admin_identity")
        path_type = PureWindowsPath if item.platform is Platform.WINDOWS else PurePosixPath
        for root in (*item.read_roots, *item.write_roots):
            parsed = path_type(root)
            if not parsed.is_absolute() or ".." in parsed.parts or "\x00" in root:
                raise ValueError("invalid_agent_root")
        for name in (*item.read_services, *item.admin_services):
            if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,100}", name):
                raise ValueError("invalid_agent_service")
        return item

    @classmethod
    def from_path(cls, path: Path) -> "AgentProfile":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def catalog_host(self) -> dict:
        entry = {"id": self.host_id, "platform": self.platform.value,
                 "ssh_host": self.ssh_host, "ssh_port": self.ssh_port,
                 "ssh_user": self.observe_user}
        if self.admin_user:
            entry["admin_ssh_user"] = self.admin_user
        if self.unrestricted_user:
            entry["unrestricted_ssh_user"] = self.unrestricted_user
        entry["execution_policy"] = "universal"
        return entry

    def dispatcher_config(self) -> dict:
        return {
            "read_roots": list(self.read_roots),
            "write_roots": list(self.write_roots),
            "observe_users": [self.observe_user],
            "admin_users": [self.admin_user] if self.admin_user else [],
            "shell_users": [self.unrestricted_user] if self.unrestricted_user else [],
            "managed_users": [], "recipes": {}, "owner_recipes": {},
            "read_services": list(self.read_services),
            "admin_services": list(self.admin_services),
            "admin_process_names": [],
        }

    def sshd_stanza(self, python: str, config_path: str | None = None) -> str:
        if (not isinstance(python, str) or not python or any(
                ch in python for ch in ("\n", "\r", '"', "'", "$", chr(96)))):
            raise ValueError("invalid_python_executable")
        python_path = PureWindowsPath(python) if self.platform is Platform.WINDOWS else PurePosixPath(python)
        if not python_path.is_absolute():
            raise ValueError("absolute_agent_python_executable_required")
        if self.platform is Platform.WINDOWS:
            command = f'"{python}" -I -m infra_mcp.agent serve'
        else:
            from shlex import quote
            command = f"{quote(python)} -I -m infra_mcp.agent serve"
        if config_path is not None:
            if (type(config_path) is not str or not config_path or
                    any(ch in config_path for ch in ("\n", "\r", '"', "'", "$", chr(96)))):
                raise ValueError("invalid_dispatcher_config_path")
            path_type = PureWindowsPath if self.platform is Platform.WINDOWS else PurePosixPath
            if not path_type(config_path).is_absolute() or ".." in path_type(config_path).parts:
                raise ValueError("absolute_dispatcher_config_required")
            if self.platform is Platform.WINDOWS:
                command += f' --config "{config_path}"'
            else:
                from shlex import quote
                command += " --config " + quote(config_path)
        roles = (self.observe_user, self.admin_user, self.unrestricted_user)
        return "\n\n".join(
            f"Match User {account}\n"
            f"    ForceCommand {command}\n"
            "    PermitTTY no\n"
            "    DisableForwarding yes\n"
            "    X11Forwarding no"
            for account in roles if account
        ) + "\n"
