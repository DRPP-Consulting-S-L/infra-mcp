"""Fresh Linux SSH agent provisioner for an audited offline Infra MCP runtime.

It provisions new OS identities and restrictive, command-pinned SSH public keys.
No sshd Match/sshd_config mutation, no DNS, no automatic sudo, no open
management port, no remote gateway/catalog changes. Unrestricted EXECUTION is
an opt-in role; optional root is a separate owner-reviewed transaction.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from .agent_profile import AgentProfile
from .hosts import Platform
from .linux_gateway_installer import (
    InstallError, _check_wheelhouse, _dir, _file, _run,
)

_ROLE_FILES = {"observe": "observe.pub", "admin": "admin.pub",
               "unrestricted": "unrestricted.pub"}
_PREFIX = "restrict,command="
_MCP_ENTRY = ("/opt/infra-mcp-agent/venv/bin/python -I -m "
              "infra_mcp.agent serve --config /etc/infra-mcp-agent/dispatcher.json")


def _ssh_ed25519(raw: bytes) -> str:
    try:
        text = raw.decode("ascii").strip()
        segments = text.split()
        if len(segments) not in (2, 3) or segments[0] != "ssh-ed25519":
            raise ValueError
        if len(segments) == 3 and (
                len(segments[2]) > 100 or
                not re.fullmatch(r"[A-Za-z0-9_.@-]+", segments[2])):
            raise ValueError
        key = base64.b64decode(segments[1], validate=True)
        if len(key) != 51 or key[:4] != b"\x00\x00\x00\x0b" or key[4:15] != b"ssh-ed25519":
            raise ValueError
        if key[15:19] != b"\x00\x00\x00\x20" or len(key[19:]) != 32:
            raise ValueError
    except (UnicodeDecodeError, ValueError, binascii.Error) as exc:
        raise InstallError("invalid_ed25519_public_key") from exc
    # Drop arbitrary user-controlled comments; keep a canonical single-line key.
    return "ssh-ed25519 " + segments[1]


def _authorized_key(key: str) -> str:
    if '"' in _MCP_ENTRY or "\n" in _MCP_ENTRY:
        raise InstallError("invalid_forced_command")
    return f'{_PREFIX}"{_MCP_ENTRY}" {key}\n'


def _roles(profile: AgentProfile) -> dict[str, str]:
    result = {"observe": profile.observe_user}
    if profile.admin_user:
        result["admin"] = profile.admin_user
    if profile.unrestricted_user:
        result["unrestricted"] = profile.unrestricted_user
    return result


def _check_bundle(bundle: Path, keys: Path) -> tuple[AgentProfile, dict[str, str]]:
    _dir(bundle)
    _dir(keys)
    try:
        profile = AgentProfile.from_dict(json.loads(_file(bundle / "agent-profile.json")))
    except (ValueError, TypeError, KeyError) as exc:
        raise InstallError("invalid_agent_profile") from exc
    if profile.platform is not Platform.LINUX:
        raise InstallError("linux_agent_only")
    try:
        dispatch = json.loads(_file(bundle / "dispatcher.json"))
        catalog = json.loads(_file(bundle / "gateway-host.json"))
    except (ValueError, TypeError) as exc:
        raise InstallError("invalid_agent_rendered_files") from exc
    if dispatch != profile.dispatcher_config() or catalog != profile.catalog_host():
        raise InstallError("agent_profile_config_drift")
    roles = _roles(profile)
    if set(x.name for x in keys.iterdir()) != {
            _ROLE_FILES[role] for role in roles}:
        raise InstallError("agent_public_key_set_mismatch")
    validated = {}
    for role in roles:
        key_file = keys / _ROLE_FILES[role]
        validated[role] = _ssh_ed25519(_file(key_file, max_bytes=1024))
    if len(set(validated.values())) != len(validated):
        raise InstallError("ssh_role_keys_must_be_distinct")
    return profile, validated


class LinuxAgentInstaller:
    def __init__(self, bundle: Path, keys: Path, wheelhouse: Path,
                 manifest: Path, approved_sha256: str, *,
                 root: Path = Path("/")):
        self.bundle, self.keys, self.wheelhouse, self.manifest = (
            bundle.absolute(), keys.absolute(), wheelhouse.absolute(),
            manifest.absolute())
        self.sha = approved_sha256
        self.root = root.absolute()
        self.opt = self.root / "opt/infra-mcp-agent"
        self.etc = self.root / "etc/infra-mcp-agent"
        self.state = self.root / "var/lib/infra-mcp-agent"

    def check(self) -> dict:
        if sys.platform != "linux" or os.name != "posix":
            raise InstallError("linux_only")
        if sys.version_info < (3, 11):
            raise InstallError("python_3_11_required")
        if self.root != Path("/") and os.environ.get("INFRA_MCP_INSTALL_TEST_MODE") != "1":
            raise InstallError("nonstandard_root_forbidden")
        for p in (self.opt, self.etc, self.state):
            if p.exists() or p.is_symlink():
                raise InstallError("existing_agent_installation_refused")
        profile, keys = _check_bundle(self.bundle, self.keys)
        if self.root == Path("/"):
            import pwd
            for account in _roles(profile).values():
                try:
                    pwd.getpwnam(account)
                except KeyError:
                    pass
                else:
                    raise InstallError("preexisting_ssh_account_refused")
        manifest = _check_wheelhouse(self.wheelhouse, self.manifest, self.sha)
        return {
            "state": "READY", "mode": "fresh_linux_agent",
            "host_id": profile.host_id, "roles": sorted(keys),
            "runtime": manifest["runtime"],
            "release_sha256": self.sha,
            "ssh_authorized_keys_force_command": True,
            "sshd_global_config_modified": False,
            "sudo_privileges_granted": False,
            "gateway_inventory_updated": False,
        }

    def _freeze(self, stage: Path):
        manifest = _check_wheelhouse(self.wheelhouse, self.manifest, self.sha)
        for part in ("bundle", "keys", "wheels"):
            (stage / part).mkdir(mode=0o700)
        for name in ("agent-profile.json", "dispatcher.json", "gateway-host.json"):
            target = stage / "bundle" / name
            target.write_bytes(_file(self.bundle / name))
            target.chmod(0o600)
        profile, keys = _check_bundle(self.bundle, self.keys)
        for role in keys:
            name = _ROLE_FILES[role]
            path = stage / "keys" / name
            path.write_bytes(_file(self.keys / name, max_bytes=1024))
            path.chmod(0o600)
        frozen_manifest = stage / "manifest.json"
        frozen_manifest.write_bytes(_file(self.manifest, max_bytes=65536))
        frozen_manifest.chmod(0o600)
        for entry in manifest["wheels"]:
            path = stage / "wheels" / entry["file"]
            with (self.wheelhouse / entry["file"]).open("rb") as source, path.open("xb") as target:
                shutil.copyfileobj(source, target, length=1024 * 1024)
            path.chmod(0o600)
        _check_wheelhouse(stage / "wheels", frozen_manifest, self.sha)
        frozen_profile, frozen_keys = _check_bundle(stage / "bundle", stage / "keys")
        if frozen_profile != profile or frozen_keys != keys:
            raise InstallError("source_changed_during_freeze")
        return frozen_profile, frozen_keys, manifest

    def apply(self) -> dict:
        if os.geteuid() != 0 or self.root != Path("/"):
            raise InstallError("real_root_required_to_activate")
        ready = self.check()
        import pwd
        if not all(shutil.which(x) for x in (
                "groupadd", "groupdel", "useradd", "userdel", "python3")):
            raise InstallError("missing_host_prerequisites")
        stage = Path(tempfile.mkdtemp(prefix=".infra-mcp-agent-staging-", dir="/root"))
        stage.chmod(0o700)
        group_created = False
        accounts = []
        created_dirs = []
        try:
            profile, keys, manifest = self._freeze(stage)
            release = self.opt / "releases" / self.sha[:16]
            try:
                _run("groupadd", "--system", "infra-mcp-agent")
                group_created = True
                import grp
                agent_gid = grp.getgrnam("infra-mcp-agent").gr_gid
                for dirpath, uid, gid, mode in (
                    (self.opt, 0, 0, 0o755),
                    (self.opt / "releases", 0, 0, 0o755),
                    (release, 0, 0, 0o755),
                    (self.etc, 0, agent_gid, 0o750),
                    (self.state, 0, 0, 0o755),
                    (self.state / "accounts", 0, 0, 0o755),
                ):
                    dirpath.mkdir(mode=mode)
                    created_dirs.append(dirpath)
                    os.chown(dirpath, uid, gid)
                    dirpath.chmod(mode)
                venv = release / "venv"
                _run(sys.executable, "-m", "venv", str(venv), timeout=120)
                _run(str(venv / "bin/pip"), "install", "--no-index", "--no-cache-dir",
                     "--disable-pip-version-check", "--find-links", str(stage / "wheels"),
                     str(stage / "wheels" / manifest["runtime"]), timeout=240)
                _run(str(venv / "bin/pip"), "check", timeout=60)
                if not (venv / "bin" / "infra-mcp-agent").is_file():
                    raise InstallError("agent_entrypoint_missing")
                symlink = self.opt / "venv"
                symlink.symlink_to(venv)
                dispatcher = self.etc / "dispatcher.json"
                with dispatcher.open("xb") as output:
                    output.write(_file(stage / "bundle" / "dispatcher.json"))
                os.chown(dispatcher, 0, agent_gid)
                dispatcher.chmod(0o640)
                for role, account in _roles(profile).items():
                    home = self.state / "accounts" / account
                    _run("useradd", "--system", "--no-create-home",
                         "--home-dir", str(home), "--shell", "/bin/sh",
                         "--gid", "infra-mcp-agent", account)
                    accounts.append(account)
                    _run("passwd", "-l", account)
                    identity = pwd.getpwnam(account)
                    home.mkdir(mode=0o700)
                    created_dirs.append(home)
                    os.chown(home, identity.pw_uid, agent_gid)
                    home.chmod(0o700)
                    ssh = home / ".ssh"
                    ssh.mkdir(mode=0o700)
                    os.chown(ssh, identity.pw_uid, agent_gid)
                    ssh.chmod(0o700)
                    authorized = ssh / "authorized_keys"
                    with authorized.open("xb") as output:
                        output.write(_authorized_key(keys[role]).encode("ascii"))
                    os.chown(authorized, identity.pw_uid, agent_gid)
                    authorized.chmod(0o600)
                # NO sshd restart: authorized_keys restrictions apply immediately.
                # Gateway enrollment is separate and requires a tested connection.
                receipt = {
                    "schema": "infra-mcp-fresh-agent-v1",
                    "host_id": profile.host_id,
                    "release_sha256": self.sha,
                    "roles": sorted(keys),
                    "status": "local_provisioned_awaiting_gateway_enrollment",
                    "sudo_granted": False,
                }
                marker = self.etc / "installation.json"
                marker.write_text(json.dumps(receipt, sort_keys=True))
                os.chown(marker, 0, agent_gid)
                marker.chmod(0o640)
                return {"state": "LOCAL_AGENT_PROVISIONED", **ready}
            except BaseException:
                # Delete first the freshly created identities/keys, not SSH config.
                for account in reversed(accounts):
                    subprocess.run(("userdel", account), check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=20)
                for path in reversed(created_dirs):
                    if path.is_dir() and not path.is_symlink():
                        shutil.rmtree(path)
                if group_created:
                    subprocess.run(("groupdel", "infra-mcp-agent"), check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=20)
                raise
        finally:
            shutil.rmtree(stage)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--keys-dir", type=Path, required=True)
    parser.add_argument("--wheelhouse", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--approved-sha256", required=True)
    act = parser.add_mutually_exclusive_group(required=True)
    act.add_argument("--check", action="store_true")
    act.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    installer = LinuxAgentInstaller(args.bundle, args.keys_dir, args.wheelhouse,
                                    args.manifest, args.approved_sha256)
    try:
        result = installer.apply() if args.apply else installer.check()
    except (InstallError, OSError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired, ValueError) as exc:
        # No SSH keys, private host data or credentials in error output.
        print("Infra MCP agent installation refused: " + type(exc).__name__,
              file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
