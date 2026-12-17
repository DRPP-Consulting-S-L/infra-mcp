"""Interactive, private first-run configuration for a generic Infra MCP installation.

This tool prepares a complete *reviewable configuration bundle*. It deliberately
does not mutate sshd, sudoers, DNS, TLS, IdP or a running MCP installation.
Applying the bundle is a separate owner-reviewed transaction until the public
service installer has independent end-to-end certification.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from urllib.parse import urlsplit

from .agent_profile import AgentProfile
from .hosts import Platform

_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
_GATEWAY_ENV = (
    "INFRA_MCP_OAUTH_ISSUER",
    "INFRA_MCP_RESOURCE_URL",
    "INFRA_MCP_INTROSPECTION_URL",
    "INFRA_MCP_INTROSPECTION_CLIENT_ID",
    "INFRA_MCP_INTROSPECTION_CLIENT_SECRET",
    "INFRA_MCP_OWNER_BASE_URL",
)
_OWNER_ENV = (
    "INFRA_MCP_OAUTH_ISSUER",
    "INFRA_MCP_OWNER_OIDC_CLIENT_ID",
    "INFRA_MCP_OWNER_OIDC_CLIENT_SECRET",
    "INFRA_MCP_OWNER_BASE_URL",
    "INFRA_MCP_OWNER_SUBJECT",
)


def https_url(value: str, *, path: str | None = None) -> str:
    """Accept an HTTPS URL with no embedded credentials, query or fragment."""
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ValueError("A nonempty HTTPS URL is required")
    if any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError("Whitespace and control characters are not allowed in URLs")
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid HTTPS URL port") from exc
    if (parsed.scheme != "https" or not parsed.netloc or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment):
        raise ValueError("Use a valid HTTPS URL without credentials, query or fragment")
    if path is not None and parsed.path != path:
        raise ValueError("The MCP resource URL must end exactly in /mcp")
    return value.rstrip("/") if path is None else value


def safe_value(value: str) -> str:
    if (not isinstance(value, str) or not value or len(value) > 4096
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError("Empty, oversized or control-character values are not permitted")
    return value


def systemd_env_value(value: str) -> str:
    safe_value(value)
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def private_env(settings: dict[str, str], fields: tuple[str, ...]) -> str:
    return "".join(f"{key}={systemd_env_value(settings[key])}\n" for key in fields)


def _windows_protect(path: Path, *, directory: bool) -> None:
    """Apply an owner-only Windows DACL before any private data is written.

    POSIX chmod bits do not secure Windows ACLs. Use well-known SID syntax,
    not localized account names, and fail closed if ACL protection fails.
    """
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        raise PermissionError("windows_system_root_unavailable")
    system32 = Path(system_root) / "System32"
    whoami, icacls = system32 / "whoami.exe", system32 / "icacls.exe"
    if not whoami.is_file() or not icacls.is_file():
        raise PermissionError("windows_acl_utilities_unavailable")
    try:
        result = subprocess.check_output(
            [str(whoami), "/user", "/fo", "csv", "/nh"],
            timeout=10, stderr=subprocess.DEVNULL)
        sids = re.findall(rb"S-1-\d+(?:-\d+){2,18}", result)
        if len(sids) != 1:
            raise ValueError("windows_owner_sid_missing")
        sid = sids[0].decode("ascii")
        perm = "(OI)(CI)F" if directory else "F"
        subprocess.run(
            [str(icacls), str(path), "/grant:r", f"*{sid}:{perm}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=True, timeout=10)
        subprocess.run(
            [str(icacls), str(path), "/inheritance:r"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=True, timeout=10)
    except (OSError, ValueError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired) as exc:
        raise PermissionError("windows_acl_protection_failed") from None


def private_mkdir(path: Path) -> None:
    """Create a new final output folder, never reuse or follow a symlink."""
    path = path.expanduser().absolute()
    if path.exists() or path.is_symlink():
        raise FileExistsError("Destination already exists; existing installs are never overwritten")
    parent = path.parent
    if not parent.is_dir() or parent.is_symlink():
        raise ValueError("The output parent must be an existing directory without symlinks")
    path.mkdir(mode=0o700)
    try:
        if os.name == "nt":
            _windows_protect(path, directory=True)
        else:
            path.chmod(0o700)
    except BaseException:
        path.rmdir()
        raise


def private_write(directory: Path, name: str, data: str | bytes) -> None:
    if "/" in name or "\\" in name or name in ("", ".", ".."):
        raise ValueError("Invalid output file name")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(directory / name, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            if os.name != "nt":
                os.fchmod(stream.fileno(), 0o600)
            stream.write(data.encode("utf-8") if isinstance(data, str) else data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "nt":
            _windows_protect(directory / name, directory=False)
    except BaseException:
        (directory / name).unlink(missing_ok=True)
        raise


def selected_platform() -> Platform:
    if os.name == "nt":
        return Platform.WINDOWS
    if sys.platform == "darwin":
        return Platform.MACOS
    return Platform.LINUX


class Prompt:
    """Small dependency-free terminal wizard, suitable for a one-command bootstrap."""

    def __init__(self, ask=None, ask_secret=None, say=None):
        self.ask = ask if ask is not None else input
        self.ask_secret = ask_secret if ask_secret is not None else getpass.getpass
        self.say = say if say is not None else print

    def section(self, number: int, title: str) -> None:
        self.say("")
        self.say("=" * 64)
        self.say(f"  INFRA MCP SETUP  |  {number:02d}  {title}")
        self.say("=" * 64)

    def value(self, label: str, *, default: str = "", check=None, secret=False) -> str:
        while True:
            prompt = f"{label}" + (f" [{default}]" if default and not secret else "") + ": "
            raw = self.ask_secret(prompt) if secret else self.ask(prompt)
            candidate = (raw if secret else (raw or default).strip())
            try:
                if not candidate:
                    raise ValueError("This field is required")
                return check(candidate) if check else safe_value(candidate)
            except ValueError as exc:
                self.say("  Invalid value: " + str(exc))

    def optional(self, label: str, default: str = "") -> str:
        return (self.ask(f"{label}" + (f" [{default}]" if default else "") + " (Enter to skip): ") or default).strip()

    def yes(self, label: str, default=False) -> bool:
        while True:
            value = (self.ask(label + (" [Y/n]: " if default else " [y/N]: ")) or "").strip().lower()
            if value in ("", "y", "n", "yes", "no"):
                return default if value == "" else value in ("y", "yes")
            self.say("  Answer y or n")

    def choice(self, title: str, values: tuple[str, ...], default=1) -> str:
        self.say(title)
        for i, choice in enumerate(values, 1):
            self.say(f"  {i}. {choice}")
        while True:
            answer = (self.ask(f"Selection [{default}]: ") or str(default)).strip()
            if answer.isdigit() and 1 <= int(answer) <= len(values):
                return values[int(answer) - 1]
            self.say("  Choose a listed number")


def _account(value: str) -> str:
    if not _FIELD.fullmatch(value):
        raise ValueError("Use a simple local OS account name")
    return value


def _host_id(value: str) -> str:
    if not _ID.fullmatch(value):
        raise ValueError("Use a lowercase host ID with letters, digits, - or _")
    return value


def _port(value: str) -> str:
    if not value.isascii() or not value.isdigit() or not 1 <= int(value) <= 65535:
        raise ValueError("Port must be from 1 to 65535")
    return str(int(value))


def _list(prompt: Prompt, label: str, *, default: str = "") -> list[str]:
    value = prompt.optional(label + " (comma separated)", default)
    return [item.strip() for item in value.split(",") if item.strip()]


def collect_gateway(prompt: Prompt) -> tuple[dict[str, str], dict]:
    prompt.section(2, "Gateway / OAuth")
    prompt.say("Configure an external OIDC provider. Values stay on this computer.")
    issuer = prompt.value("OIDC issuer URL", check=https_url)
    resource = prompt.value("Public MCP URL (https://.../mcp)",
                            check=lambda x: https_url(x, path="/mcp"))
    owner = prompt.value("Public owner portal URL", check=https_url)
    introspect = prompt.value("OIDC token introspection URL", check=https_url)
    introspect_id = prompt.value("OIDC introspection client ID")
    introspect_secret = prompt.value("OIDC introspection client secret", secret=True)
    owner_id = prompt.value("OIDC owner portal client ID")
    owner_secret = prompt.value("OIDC owner portal client secret", secret=True)
    subject = prompt.value("Verified OIDC owner subject (sub)")
    prompt.section(3, "TLS / Ingress")
    ingress = prompt.choice("How will HTTPS reach this host?", (
        "Existing HTTPS reverse proxy",
        "Cloudflare Tunnel (manual owner configuration)",
        "Tailscale HTTPS (manual owner configuration)",
        "Other HTTPS ingress (manual owner configuration)",
    ))
    values = {
        "INFRA_MCP_OAUTH_ISSUER": issuer,
        "INFRA_MCP_RESOURCE_URL": resource,
        "INFRA_MCP_OWNER_BASE_URL": owner,
        "INFRA_MCP_INTROSPECTION_URL": introspect,
        "INFRA_MCP_INTROSPECTION_CLIENT_ID": introspect_id,
        "INFRA_MCP_INTROSPECTION_CLIENT_SECRET": introspect_secret,
        "INFRA_MCP_OWNER_OIDC_CLIENT_ID": owner_id,
        "INFRA_MCP_OWNER_OIDC_CLIENT_SECRET": owner_secret,
        "INFRA_MCP_OWNER_SUBJECT": subject,
    }
    return values, {"ingress": ingress, "exposure": "loopback-only until HTTPS is configured"}


def collect_agent(prompt: Prompt) -> AgentProfile:
    prompt.section(4, "Host enrollment / roles")
    platform = selected_platform()
    prompt.say("Host platform detected: " + platform.value)
    host_id = prompt.value("Host ID", check=_host_id)
    host = prompt.value("SSH hostname or IP address")
    port = int(prompt.value("SSH port", default="22", check=_port))
    observe = prompt.value("Read-only OS account", default="mcp-observe", check=_account)
    enable_admin = prompt.yes("Enable separate managed/admin identity?", default=True)
    admin = prompt.value("Managed/admin OS account", default="mcp-admin",
                         check=_account) if enable_admin else None
    enable_unrestricted = prompt.yes("Enable unrestricted host command execution?", default=False)
    unrestricted = None
    if enable_unrestricted:
        prompt.say("WARNING: unrestricted grants allow arbitrary commands under the shell identity.")
        prompt.say("Owner approval remains mandatory. Sudo/root is a separate explicit host choice.")
        acknowledgement = prompt.value("Type ENABLE to confirm unrestricted mode")
        if acknowledgement != "ENABLE":
            raise ValueError("Unrestricted mode was not confirmed")
        unrestricted = prompt.value("Unrestricted OS account", default="mcp-shell", check=_account)
    roots_default = "C:\\infra-mcp-managed" if platform is Platform.WINDOWS else "/srv/infra-mcp-managed"
    read_roots = _list(prompt, "Read roots", default=roots_default)
    write_roots = _list(prompt, "Managed write roots", default=roots_default) if admin else []
    read_services = _list(prompt, "Readable service names")
    admin_services = _list(prompt, "Controllable service names") if admin else []
    profile = {
        "schema": "infra-mcp-agent-profile-v1",
        "host_id": host_id,
        "platform": platform.value,
        "ssh_host": host,
        "ssh_port": port,
        "observe_user": observe,
        "admin_user": admin,
        "unrestricted_user": unrestricted,
        "read_roots": read_roots,
        "write_roots": write_roots,
        "read_services": read_services,
        "admin_services": admin_services,
    }
    return AgentProfile.from_dict(profile)


def _profile_dict(profile: AgentProfile) -> dict:
    return {
        "schema": "infra-mcp-agent-profile-v1",
        "host_id": profile.host_id,
        "platform": profile.platform.value,
        "ssh_host": profile.ssh_host,
        "ssh_port": profile.ssh_port,
        "observe_user": profile.observe_user,
        "admin_user": profile.admin_user,
        "unrestricted_user": profile.unrestricted_user,
        "read_roots": list(profile.read_roots),
        "write_roots": list(profile.write_roots),
        "read_services": list(profile.read_services),
        "admin_services": list(profile.admin_services),
    }


def build_files(mode: str, gateway: dict | None, ingress: dict | None,
                profile: AgentProfile | None) -> dict[str, str | bytes]:
    files: dict[str, str | bytes] = {}
    if mode in ("Gateway", "Gateway + Agent"):
        if gateway is None or ingress is None:
            raise ValueError("Missing gateway configuration")
        for url in ("INFRA_MCP_OAUTH_ISSUER", "INFRA_MCP_RESOURCE_URL",
                    "INFRA_MCP_INTROSPECTION_URL", "INFRA_MCP_OWNER_BASE_URL"):
            https_url(gateway[url], path="/mcp" if url == "INFRA_MCP_RESOURCE_URL" else None)
        files["gateway.env"] = private_env(gateway, _GATEWAY_ENV)
        files["owner.env"] = private_env(gateway, _OWNER_ENV)
        files["ingress-plan.json"] = json.dumps(ingress, indent=2) + "\n"
        files["hosts.json"] = '{"hosts": []}\n'
        # Never require public users to invent cryptographic audit/session keys.
        files["audit.key"] = secrets.token_bytes(32)
        files["cookie.secret"] = secrets.token_urlsafe(56) + "\n"
    if mode in ("Agent", "Gateway + Agent"):
        if profile is None:
            raise ValueError("Missing agent profile")
        files["agent-profile.json"] = json.dumps(_profile_dict(profile), indent=2) + "\n"
        files["dispatcher.json"] = json.dumps(profile.dispatcher_config(), indent=2) + "\n"
        files["gateway-host.json"] = json.dumps(profile.catalog_host(), indent=2) + "\n"
        agent_python = ("C:\\infra-mcp\\venv\\Scripts\\python.exe"
                        if profile.platform is Platform.WINDOWS
                        else "/opt/infra-mcp-agent/venv/bin/python")
        config_path = ("C:\\infra-mcp\\dispatcher.json"
                       if profile.platform is Platform.WINDOWS
                       else "/etc/infra-mcp-agent/dispatcher.json")
        files["sshd-match.conf"] = profile.sshd_stanza(agent_python, config_path)
    files["NEXT-STEPS.txt"] = (
        "Infra MCP private setup bundle. Do not commit or share this directory.\n"
        "Status: GENERATED, NOT INSTALLED, NOT EXPOSED TO THE INTERNET.\n"
        "The external OIDC clients, TLS ingress, SSH users/keys and optional sudo\n"
        "must be provisioned and verified independently by their owner.\n"
        "Use the release's reviewed, checkpointed owner installer for activation.\n"
        "Never overwrite a running deployment from a first-run wizard.\n"
    )
    return files


def save_bundle(output: Path, files: dict[str, str | bytes]) -> None:
    output = output.expanduser().absolute()
    old_umask = os.umask(0o077)
    try:
        private_mkdir(output)
        try:
            for name, content in files.items():
                private_write(output, name, content)
        except BaseException:
            # Do not leave a partial secret bundle after failure.
            for name in files:
                (output / name).unlink(missing_ok=True)
            output.rmdir()
            raise
    finally:
        os.umask(old_umask)


def setup(prompt: Prompt, output: Path) -> dict:
    prompt.section(1, "Welcome")
    prompt.say("Single-host or multi-host MCP | OAuth | owner approvals | rollback")
    prompt.say("No telemetry. No infrastructure details are sent anywhere.")
    mode = prompt.choice("What do you want to configure?", ("Gateway", "Agent", "Gateway + Agent"))
    gateway = ingress = profile = None
    if mode in ("Gateway", "Gateway + Agent"):
        gateway, ingress = collect_gateway(prompt)
    if mode in ("Agent", "Gateway + Agent"):
        profile = collect_agent(prompt)
    files = build_files(mode, gateway, ingress, profile)
    prompt.section(5, "Review / confirmation")
    prompt.say("Mode: " + mode)
    prompt.say("Files: " + ", ".join(sorted(files)))
    prompt.say("Secrets: [hidden]")
    prompt.say("Remote services changed: NONE")
    prompt.say("Existing configurations overwritten: NONE")
    if not prompt.yes("Create this private configuration bundle?", default=False):
        return {"state": "cancelled", "created": False}
    save_bundle(output, files)
    prompt.say("Prepared private bundle. Service installation has NOT been performed.")
    prompt.say("Output: " + str(output.expanduser().absolute()))
    return {"state": "prepared", "created": True, "files": sorted(files)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Interactive first-run Infra MCP setup")
    parser.add_argument("--output", type=Path, help="Fresh directory; will be mode 0700")
    args = parser.parse_args(argv)
    if not sys.stdin.isatty():
        parser.error("An interactive terminal is required. Use a real TTY; do not pipe answers.")
    output = args.output or (Path.home() / (".infra-mcp-setup-" + secrets.token_hex(5)))
    try:
        setup(Prompt(), output)
    except (ValueError, PermissionError, OSError) as exc:
        # Never emit secret values or config content even on failure.
        print("Setup failed: " + type(exc).__name__, file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nSetup cancelled; no changes were applied.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
