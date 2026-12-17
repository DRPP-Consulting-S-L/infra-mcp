"""Safety tests for the Linux gateway installer (no root/services needed)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import sys
from unittest.mock import patch

from infra_mcp.linux_gateway_installer import (
    GATEWAY_KEYS, LinuxGatewayInstaller, InstallError,
    _check_config, _check_wheelhouse, _unit,
)
from infra_mcp.setup_wizard import build_files, save_bundle


def settings() -> dict[str, str]:
    return {
        "INFRA_MCP_OAUTH_ISSUER": "https://id.example.org/realms/infra",
        "INFRA_MCP_RESOURCE_URL": "https://mcp.example.org/mcp",
        "INFRA_MCP_OWNER_BASE_URL": "https://owner.example.org",
        "INFRA_MCP_INTROSPECTION_URL": "https://id.example.org/introspect",
        "INFRA_MCP_INTROSPECTION_CLIENT_ID": "resource-test",
        "INFRA_MCP_INTROSPECTION_CLIENT_SECRET": "EXAMPLE-TEST-ONLY-CLIENT-SECRET",
        "INFRA_MCP_OWNER_OIDC_CLIENT_ID": "owner-test",
        "INFRA_MCP_OWNER_OIDC_CLIENT_SECRET": "EXAMPLE-TEST-ONLY-OWNER-SECRET",
        "INFRA_MCP_OWNER_SUBJECT": "test-owner-oidc-sub",
    }


@unittest.skipUnless(sys.platform == "linux", "Linux-only provisioning")
class InstallerTest(unittest.TestCase):
    def setUp(self):
        self.sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(self.sandbox.cleanup)
        self.base = Path(self.sandbox.name)
        self.bundle = self.base / "private_bundle"
        save_bundle(self.bundle, build_files("Gateway", settings(),
                                           {"ingress": "existing TLS proxy"}, None))
        self.wheels = self.base / "private_wheels"
        self.wheels.mkdir(mode=0o700)
        self.wheels.chmod(0o700)
        self.wheel_file = "infra_mcp-0.6.0-py3-none-any.whl"
        self.wheel_bytes = b"offline-public-test-wheel-placeholder"
        (self.wheels / self.wheel_file).write_bytes(self.wheel_bytes)
        self.manifest = self.base / "manifest.json"
        self.write_manifest()
        self.root = self.base / "isolated_root"
        (self.root / "etc/systemd/system").mkdir(parents=True)
        self.installer = LinuxGatewayInstaller(self.bundle, self.wheels,
                                               self.manifest, self.manifest_sha,
                                               root=self.root)

    def write_manifest(self):
        info = {
            "schema": "infra-mcp-offline-wheels-v1",
            "runtime": self.wheel_file,
            "wheels": [{
                "file": self.wheel_file,
                "sha256": hashlib.sha256(self.wheel_bytes).hexdigest(),
            }],
        }
        self.manifest.write_text(json.dumps(info, sort_keys=True), encoding="utf-8")
        self.manifest.chmod(0o600)
        self.manifest_sha = hashlib.sha256(self.manifest.read_bytes()).hexdigest()

    def check(self):
        with patch.dict(os.environ, {"INFRA_MCP_INSTALL_TEST_MODE": "1"}):
            return self.installer.check()

    def test_preflight_is_read_only(self):
        result = self.check()
        self.assertEqual(result["state"], "READY")
        self.assertEqual(result["gateway"], "127.0.0.1:8000")
        self.assertFalse(result["modifies_existing_server"])
        self.assertFalse(self.installer.etc.exists())
        self.assertFalse(self.installer.opt.exists())
        self.assertFalse(self.installer.state.exists())

    def test_existing_install_is_never_modified(self):
        self.installer.etc.mkdir(parents=True)
        sentinel = self.installer.etc / "must-stay"
        sentinel.write_text("protected")
        with self.assertRaisesRegex(InstallError, "existing_infra_mcp_installation_refused"):
            self.check()
        self.assertEqual(sentinel.read_text(), "protected")

    def test_existing_unit_is_never_modified(self):
        path = self.installer.units / "infra-mcp-owner.service"
        path.write_text("keep prior unit")
        with self.assertRaises(InstallError):
            self.check()
        self.assertEqual(path.read_text(), "keep prior unit")

    def test_wheel_manifest_must_match_external_approved_digest(self):
        self.installer.approved_sha256 = "0" * 64
        with self.assertRaisesRegex(InstallError, "release_manifest_sha_mismatch"):
            self.check()
        self.assertFalse(self.installer.etc.exists())

    def test_unlisted_wheel_rejected(self):
        (self.wheels / "unreviewed-1.0-py3-none-any.whl").write_bytes(b"no")
        with self.assertRaisesRegex(InstallError, "wheelhouse_contains_unreviewed_files"):
            self.check()

    def test_wheel_digest_mismatch_rejected(self):
        (self.wheels / self.wheel_file).write_bytes(b"tampered after manifest")
        with self.assertRaisesRegex(InstallError, "release_wheel_sha_mismatch"):
            self.check()

    def test_untrusted_private_config_permissions_rejected(self):
        p = self.bundle / "audit.key"
        p.chmod(0o644)
        with self.assertRaisesRegex(InstallError, "private_file_missing_or_permissions_unsafe"):
            self.check()

    def test_missing_or_wrong_audit_key_rejected(self):
        p = self.bundle / "audit.key"
        p.write_bytes(b"short")
        with self.assertRaisesRegex(InstallError, "audit_key_must_be_32_bytes"):
            self.check()

    def test_inconsistent_oidc_issuer_rejected(self):
        p = self.bundle / "owner.env"
        p.write_text(p.read_text().replace("https://id.example.org/realms/infra",
                                           "https://wrong.example.org/realms/infra"))
        with self.assertRaisesRegex(InstallError, "owner_gateway_authentication_mismatch"):
            self.check()

    def test_environment_injection_is_rejected(self):
        p = self.bundle / "gateway.env"
        p.write_text(p.read_text() + 'MALICIOUS="anything"\n')
        with self.assertRaises(InstallError):
            self.check()

    def test_cannot_apply_without_real_root_even_in_test_mode(self):
        with self.assertRaisesRegex(InstallError, "real_root_required_to_activate"):
            self.installer.apply()

    def test_root_stage_freezes_user_owned_wheels_and_secrets(self):
        stage = self.base / "protected-stage-simulation"
        stage.mkdir(mode=0o700)
        frozen_bundle, frozen_wheels, info = self.installer._freeze_inputs(stage)
        self.assertEqual(info["runtime"], self.wheel_file)
        self.assertEqual((frozen_wheels / self.wheel_file).read_bytes(), self.wheel_bytes)
        original_audit = (frozen_bundle / "audit.key").read_bytes()
        (self.wheels / self.wheel_file).write_bytes(b"mutated-by-untrusted-source")
        (self.bundle / "audit.key").write_bytes(b"mutated")
        self.assertEqual((frozen_wheels / self.wheel_file).read_bytes(),
                         self.wheel_bytes)
        self.assertEqual((frozen_bundle / "audit.key").read_bytes(), original_audit)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600
                            for p in (*frozen_bundle.iterdir(), *frozen_wheels.iterdir())))

    def test_service_units_are_hardened_and_local(self):
        release = Path("/opt/infra-mcp/releases/abc")
        gateway = _unit(release, owner=False)
        owner = _unit(release, owner=True)
        self.assertIn("LoadCredential=audit.key:/etc/infra-mcp/audit.key", gateway)
        self.assertIn("--audit-key %d/audit.key", gateway)
        self.assertIn("LoadCredential=cookie.secret:/etc/infra-mcp/cookie.secret", owner)
        self.assertIn("INFRA_MCP_COOKIE_SECRET_FILE=%d/cookie.secret", owner)
        self.assertIn("NoNewPrivileges=true", gateway)
        self.assertIn("ProtectSystem=strict", gateway)
        self.assertIn("User=infra-mcp", gateway)
        self.assertIn("--listen-port 8000", gateway)
        self.assertIn("--listen-port 8001", owner)
        self.assertIn("INFRA_MCP_COOKIE_SECRET_FILE=", owner)
        self.assertNotIn("sudo", gateway)
        self.assertNotIn("0.0.0.0", gateway)


if __name__ == "__main__":
    unittest.main()
