"""Linux gateway installer for audited, pinned OFFLINE Infra MCP runtime wheels.

This installer is deliberately Linux/systemd-only, and refuses ANY existing
Infra MCP installation. It never configures DNS, a reverse proxy, an IdP,
SSH, or an unrestricted OS account. Those require separate owner steps.

SHA-256 pinning is necessary but not sufficient for software provenance:
the reviewed manifest digest MUST come from a trusted release channel.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import urllib.error
import urllib.request

from .setup_wizard import https_url

CONFIG_FILES = ("gateway.env", "owner.env", "hosts.json", "audit.key", "cookie.secret")
GATEWAY_KEYS = {
    "INFRA_MCP_OAUTH_ISSUER", "INFRA_MCP_RESOURCE_URL",
    "INFRA_MCP_INTROSPECTION_URL", "INFRA_MCP_INTROSPECTION_CLIENT_ID",
    "INFRA_MCP_INTROSPECTION_CLIENT_SECRET", "INFRA_MCP_OWNER_BASE_URL",
}
OWNER_KEYS = {
    "INFRA_MCP_OAUTH_ISSUER", "INFRA_MCP_OWNER_OIDC_CLIENT_ID",
    "INFRA_MCP_OWNER_OIDC_CLIENT_SECRET", "INFRA_MCP_OWNER_BASE_URL",
    "INFRA_MCP_OWNER_SUBJECT",
}
UNIT_NAMES = ("infra-mcp-gateway.service", "infra-mcp-owner.service")
WHEEL_FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,180}\.whl\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")


class InstallError(Exception):
    pass


def digest(path: Path, *, limit: int = 100 * 1024 * 1024) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise InstallError("untrusted_install_input")
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def _file(path: Path, *, max_bytes: int = 16 * 1024) -> bytes:
    if (path.is_symlink() or not path.is_file() or path.stat().st_size > max_bytes
            or stat.S_IMODE(path.stat().st_mode) & 0o077):
        raise InstallError("private_file_missing_or_permissions_unsafe")
    return path.read_bytes()


def _dir(path: Path) -> None:
    if (path.is_symlink() or not path.is_dir()
            or stat.S_IMODE(path.stat().st_mode) & 0o077):
        raise InstallError("configuration_directory_must_be_private")


def _environment(content: bytes, expected: set[str]) -> dict[str, str]:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InstallError("invalid_environment_file") from exc
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            raise InstallError("invalid_environment_assignment")
        key, raw = line.split("=", 1)
        if key not in expected or key in result or not raw.startswith('"'):
            raise InstallError("invalid_environment_variable")
        try:
            value = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise InstallError("invalid_environment_quoting") from exc
        if not isinstance(value, str) or not value or any(ord(x) < 32 for x in value):
            raise InstallError("invalid_environment_value")
        result[key] = value
    if set(result) != expected:
        raise InstallError("missing_required_environment")
    return result


def _check_config(bundle: Path) -> dict:
    _dir(bundle)
    data = {name: _file(bundle / name) for name in CONFIG_FILES}
    if len(data["audit.key"]) != 32:
        raise InstallError("audit_key_must_be_32_bytes")
    if len(data["cookie.secret"].strip()) < 48:
        raise InstallError("owner_cookie_secret_too_short")
    gateway = _environment(data["gateway.env"], GATEWAY_KEYS)
    owner = _environment(data["owner.env"], OWNER_KEYS)
    if (gateway["INFRA_MCP_OAUTH_ISSUER"] != owner["INFRA_MCP_OAUTH_ISSUER"]
            or gateway["INFRA_MCP_OWNER_BASE_URL"] != owner["INFRA_MCP_OWNER_BASE_URL"]):
        raise InstallError("owner_gateway_authentication_mismatch")
    for name in ("INFRA_MCP_OAUTH_ISSUER", "INFRA_MCP_RESOURCE_URL",
                 "INFRA_MCP_INTROSPECTION_URL", "INFRA_MCP_OWNER_BASE_URL"):
        https_url(gateway[name], path="/mcp" if name == "INFRA_MCP_RESOURCE_URL" else None)
    try:
        inventory = json.loads(data["hosts.json"])
    except ValueError as exc:
        raise InstallError("invalid_hosts_inventory") from exc
    if inventory != {"hosts": []}:
        raise InstallError("fresh_install_requires_empty_inventory")
    return {"gateway": gateway, "owner": owner}


def _check_wheelhouse(folder: Path, manifest: Path, expected_sha: str) -> dict:
    if not _SHA.fullmatch(expected_sha):
        raise InstallError("invalid_approved_release_manifest_sha")
    _dir(folder)
    if digest(manifest, limit=65536) != expected_sha:
        raise InstallError("release_manifest_sha_mismatch")
    try:
        document = json.loads(_file(manifest, max_bytes=65536))
    except (ValueError, TypeError) as exc:
        raise InstallError("invalid_release_manifest") from exc
    if (type(document) is not dict or set(document) != {"schema", "runtime", "wheels"}
            or document["schema"] != "infra-mcp-offline-wheels-v1"
            or type(document["runtime"]) is not str
            or type(document["wheels"]) is not list
            or not document["wheels"] or len(document["wheels"]) > 40):
        raise InstallError("invalid_release_manifest_schema")
    listed: set[str] = set()
    for entry in document["wheels"]:
        if (type(entry) is not dict or set(entry) != {"file", "sha256"}
                or type(entry["file"]) is not str or not WHEEL_FILE.fullmatch(entry["file"])
                or entry["file"] in listed or not isinstance(entry["sha256"], str)
                or not _SHA.fullmatch(entry["sha256"])):
            raise InstallError("invalid_release_wheel_entry")
        listed.add(entry["file"])
        if digest(folder / entry["file"]) != entry["sha256"]:
            raise InstallError("release_wheel_sha_mismatch")
    if set(p.name for p in folder.iterdir()) != listed:
        raise InstallError("wheelhouse_contains_unreviewed_files")
    if document["runtime"] not in listed or not document["runtime"].startswith("infra_mcp-"):
        raise InstallError("runtime_wheel_not_specified")
    return document


def gateway_requirement(runtime_wheel: str) -> str:
    """Return an offline pip requirement including gateway dependencies."""
    if not isinstance(runtime_wheel, str):
        raise InstallError("invalid_runtime_wheel_name")
    fields = runtime_wheel.split("-")
    if (len(fields) != 5 or fields[0] != "infra_mcp"
            or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}(?:rc[0-9]+)?", fields[1])
            or fields[2:] != ["py3", "none", "any.whl"]):
        raise InstallError("unrecognized_runtime_wheel_version")
    return "infra-mcp[gateway]==" + fields[1]


def _unit(release: Path, owner: bool) -> str:
    binary = "infra-mcp-owner-web" if owner else "infra-mcp-http"
    args = ("--state /var/lib/infra-mcp/state.sqlite3 "
            "--audit-key %d/audit.key "
            "--listen-port 8001" if owner else
            "--inventory /etc/infra-mcp/hosts.json "
            "--state /var/lib/infra-mcp/state.sqlite3 "
            "--audit-key %d/audit.key "
            "--listen-port 8000")
    name = "Owner approvals" if owner else "Authenticated gateway"
    env = "/etc/infra-mcp/owner.env" if owner else "/etc/infra-mcp/gateway.env"
    extra = ("LoadCredential=cookie.secret:/etc/infra-mcp/cookie.secret\n"
             "Environment=INFRA_MCP_COOKIE_SECRET_FILE=%d/cookie.secret\n") if owner else ""
    return (
        "[Unit]\nDescription=Infra MCP " + name +
        "\nWants=network-online.target\nAfter=network-online.target\n"
        "\n[Service]\nType=simple\nUser=infra-mcp\nGroup=infra-mcp\n"
        "WorkingDirectory=" + str(release) + "\nEnvironmentFile=" + env + "\n" +
        "LoadCredential=audit.key:/etc/infra-mcp/audit.key\n" + extra +
        "ExecStart=" + str(release / "venv" / "bin" / binary) + " " + args +
        "\nRestart=on-failure\nRestartSec=3\nUMask=0077\n"
        "NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\n"
        "ProtectHome=true\nPrivateDevices=true\nProtectKernelTunables=true\n"
        "ProtectKernelModules=true\nProtectControlGroups=true\n"
        "ReadWritePaths=/var/lib/infra-mcp\n"
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"
        "MemoryMax=1G\nCPUQuota=200%\n\n[Install]\nWantedBy=multi-user.target\n"
    )


def _run(*args: str, timeout: int = 90) -> None:
    subprocess.run(args, check=True, timeout=timeout, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)


class LinuxGatewayInstaller:
    """Fresh-install-only transaction; remote hosts and existing deployments untouched."""

    def __init__(self, bundle: Path, wheelhouse: Path, manifest: Path,
                 approved_sha256: str, *, root: Path = Path("/")):
        self.bundle, self.wheelhouse, self.manifest = (
            bundle.absolute(), wheelhouse.absolute(), manifest.absolute())
        self.approved_sha256 = approved_sha256
        self.root = root.absolute()
        self.etc = self.root / "etc/infra-mcp"
        self.opt = self.root / "opt/infra-mcp"
        self.state = self.root / "var/lib/infra-mcp"
        self.units = self.root / "etc/systemd/system"
        self.marker = self.state / "fresh-install.json"

    def check(self) -> dict:
        if sys.platform != "linux" or os.name != "posix":
            raise InstallError("linux_only")
        if sys.version_info < (3, 11):
            raise InstallError("python_3_11_required")
        if self.root != Path("/") and os.environ.get("INFRA_MCP_INSTALL_TEST_MODE") != "1":
            raise InstallError("nonstandard_root_forbidden")
        for path in (self.etc, self.opt, self.state, *(self.units / n for n in UNIT_NAMES)):
            if path.exists() or path.is_symlink():
                raise InstallError("existing_infra_mcp_installation_refused")
        if not self.units.is_dir():
            raise InstallError("systemd_unit_directory_missing")
        if self.root == Path("/"):
            import pwd
            try:
                pwd.getpwnam("infra-mcp")
            except KeyError:
                pass
            else:
                raise InstallError("existing_service_identity_refused")
        config = _check_config(self.bundle)
        wheels = _check_wheelhouse(self.wheelhouse, self.manifest, self.approved_sha256)
        return {
            "state": "READY",
            "mode": "fresh_gateway",
            "runtime": wheels["runtime"],
            "release_sha256": self.approved_sha256,
            "gateway": "127.0.0.1:8000",
            "owner": "127.0.0.1:8001",
            "oidc": "external_owner_provisioned",
            "https_ingress": "requires_separate_owner_configuration",
            "modifies_existing_server": False,
            "configuration_valid": bool(config),
        }

    def _write(self, target: Path, contents: bytes, *, uid: int, gid: int,
               mode: int = 0o640) -> None:
        with target.open("xb") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(target, uid, gid)
        target.chmod(mode)

    def _freeze_inputs(self, stage: Path) -> tuple[Path, Path, dict]:
        """Freeze untrusted user-owned input before any privileged installation.

        Call only with a freshly allocated, root-owned 0700 stage. The source
        wheelhouse may be user writable; it is NEVER passed directly to pip.
        """
        frozen_bundle = stage / "bundle"
        frozen_wheels = stage / "wheels"
        frozen_bundle.mkdir(mode=0o700)
        frozen_wheels.mkdir(mode=0o700)
        original = _check_wheelhouse(self.wheelhouse, self.manifest,
                                     self.approved_sha256)
        for name in CONFIG_FILES:
            target = frozen_bundle / name
            target.write_bytes(_file(self.bundle / name))
            target.chmod(0o600)
        pinned_manifest = stage / "manifest.json"
        pinned_manifest.write_bytes(_file(self.manifest, max_bytes=65536))
        pinned_manifest.chmod(0o600)
        for entry in original["wheels"]:
            name = entry["file"]  # Verified against the no-slashes wheel regex.
            target = frozen_wheels / name
            with (self.wheelhouse / name).open("rb") as source, target.open("xb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            target.chmod(0o600)
        # Recheck the COPIED files. A concurrent source mutation fails closed.
        checked = _check_wheelhouse(frozen_wheels, pinned_manifest,
                                    self.approved_sha256)
        _check_config(frozen_bundle)
        return frozen_bundle, frozen_wheels, checked

    def apply(self) -> dict:
        if os.geteuid() != 0 or self.root != Path("/"):
            raise InstallError("real_root_required_to_activate")
        ready = self.check()
        import pwd
        if not all(shutil.which(x) for x in (
                "useradd", "userdel", "systemctl", "python3")):
            raise InstallError("missing_host_prerequisites")
        import tempfile
        # Only root can modify this stage. Never run pip on user-writable wheels.
        stage = Path(tempfile.mkdtemp(prefix=".infra-mcp-staging-", dir="/root"))
        stage.chmod(0o700)
        try:
            frozen_bundle, frozen_wheels, wheels = self._freeze_inputs(stage)
            release = self.opt / "releases" / self.approved_sha256[:16]
            created_user = False
            created_paths: list[Path] = []
            registered_units: list[Path] = []
            try:
                _run("useradd", "--system", "--no-create-home", "--home-dir",
                     "/var/lib/infra-mcp", "--shell", "/usr/sbin/nologin",
                     "--user-group", "infra-mcp")
                created_user = True
                identity = pwd.getpwnam("infra-mcp")
                for path, uid, gid, mode in (
                    (self.opt, 0, 0, 0o755),
                    (self.opt / "releases", 0, 0, 0o755),
                    (release, 0, 0, 0o755),
                    (self.etc, 0, identity.pw_gid, 0o750),
                    (self.state, identity.pw_uid, identity.pw_gid, 0o700),
                ):
                    path.mkdir(mode=mode)
                    created_paths.append(path)
                    os.chown(path, uid, gid)
                    path.chmod(mode)
                venv = release / "venv"
                _run(sys.executable, "-m", "venv", str(venv), timeout=120)
                # Offline wheels cannot change after being frozen by root.
                # Installing a bare wheel omits optional gateway dependencies
                # (OAuth, ASGI and MCP SDK). Resolve the pinned gateway extra
                # exclusively from the reviewed offline wheelhouse instead.
                requirement = gateway_requirement(wheels["runtime"])
                _run(str(venv / "bin/pip"), "install", "--no-index", "--no-cache-dir",
                     "--disable-pip-version-check", "--find-links", str(frozen_wheels),
                     requirement, timeout=240)
                _run(str(venv / "bin/pip"), "check", timeout=60)
                for binary in ("infra-mcp-http", "infra-mcp-owner-web"):
                    if not (venv / "bin" / binary).is_file():
                        raise InstallError("runtime_missing_required_entrypoint")
                for name in CONFIG_FILES:
                    # Runtime code rejects group-readable audit.key; systemd
                    # LoadCredential securely delivers the root-only secret.
                    is_inventory = name == "hosts.json"
                    self._write(self.etc / name, _file(frozen_bundle / name),
                                uid=0, gid=identity.pw_gid if is_inventory else 0,
                                mode=0o640 if is_inventory else 0o600)
                for name, owner in zip(UNIT_NAMES, (False, True)):
                    path = self.units / name
                    self._write(path, _unit(release, owner).encode("utf-8"),
                                uid=0, gid=0, mode=0o644)
                    registered_units.append(path)
                _run("systemctl", "daemon-reload")
                for name in UNIT_NAMES:
                    _run("systemctl", "enable", "--now", name)
                for name in UNIT_NAMES:
                    _run("systemctl", "is-active", "--quiet", name)
                # Owner portal is HTTP loopback-only, behind owner-managed TLS.
                with socket.create_connection(("127.0.0.1", 8001), timeout=4):
                    pass
                # Only the authenticated resource endpoint may be reachable.
                try:
                    urllib.request.urlopen("http://127.0.0.1:8000/mcp", timeout=4)
                except urllib.error.HTTPError as exc:
                    if exc.code != 401:
                        raise InstallError("gateway_authentication_probe_failed") from exc
                else:
                    raise InstallError("gateway_is_not_protected")
                receipt = {
                    "schema": "infra-mcp-fresh-install-v1",
                    "release_sha256": self.approved_sha256,
                    "runtime": wheels["runtime"],
                    "status": "installed_local_only",
                    "configuration_source": "private_owner_wizard",
                    "ingress_published": False,
                }
                self._write(self.marker, json.dumps(receipt, sort_keys=True).encode(),
                            uid=identity.pw_uid, gid=identity.pw_gid, mode=0o600)
                return {"state": "INSTALLED", **ready}
            except BaseException:
                # This transaction owns only files/identities absent at preflight.
                # No existing service or customer data is ever overwritten.
                for unit in UNIT_NAMES:
                    subprocess.run(("systemctl", "disable", "--now", unit), check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=20)
                for path in reversed(registered_units):
                    path.unlink(missing_ok=True)
                subprocess.run(("systemctl", "daemon-reload"), check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=20)
                for path in reversed(created_paths):
                    if path.is_dir() and not path.is_symlink():
                        shutil.rmtree(path)
                if created_user:
                    deletion = subprocess.run(("userdel", "infra-mcp"), check=False,
                                              stdout=subprocess.DEVNULL,
                                              stderr=subprocess.DEVNULL, timeout=20)
                    if deletion.returncode == 0 and shutil.which("groupdel"):
                        subprocess.run(("groupdel", "infra-mcp"), check=False,
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=20)
                raise
        finally:
            shutil.rmtree(stage)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--wheelhouse", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--approved-sha256", required=True,
                        help="Reviewed SHA-256 of the OFFLINE WHEELHOUSE MANIFEST")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true")
    group.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    installer = LinuxGatewayInstaller(args.bundle, args.wheelhouse,
                                     args.manifest, args.approved_sha256)
    try:
        result = installer.apply() if args.apply else installer.check()
    except (InstallError, OSError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired, ValueError) as exc:
        # No secrets, OAuth values, source paths or manifest contents in errors.
        print("Infra MCP installation refused: " + type(exc).__name__, file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
