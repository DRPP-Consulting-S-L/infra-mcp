"""Linux SSH agent installer dry-run and immutable key safety tests."""
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import sys
from unittest.mock import patch

from infra_mcp.agent_profile import AgentProfile
from infra_mcp.linux_agent_installer import (
    LinuxAgentInstaller, InstallError, _authorized_key, _ssh_ed25519,
)
from infra_mcp.setup_wizard import build_files, save_bundle


def key(label: str, code: int) -> str:
    public_blob = (b"\x00\x00\x00\x0bssh-ed25519" +
                   b"\x00\x00\x00\x20" + bytes([code]) * 32)
    return "ssh-ed25519 " + base64.b64encode(public_blob).decode() + " " + label


def profile() -> AgentProfile:
    return AgentProfile.from_dict({
        "schema": "infra-mcp-agent-profile-v1",
        "host_id": "example-node",
        "platform": "linux",
        "ssh_host": "node.example.org",
        "ssh_port": 22,
        "observe_user": "mcp-observe",
        "admin_user": "mcp-admin",
        "unrestricted_user": "mcp-shell",
        "read_roots": ["/srv/work"],
        "write_roots": ["/srv/work"],
        "read_services": [],
        "admin_services": [],
    })


@unittest.skipUnless(sys.platform == "linux", "Linux-only provisioning")
class AgentInstallerTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.bundle = self.root / "private_bundle"
        save_bundle(self.bundle, build_files("Agent", None, None, profile()))
        self.keys = self.root / "keys"
        self.keys.mkdir(mode=0o700)
        self.keys.chmod(0o700)
        for filename, pub in (
                ("observe.pub", key("observe", 1)),
                ("admin.pub", key("admin", 2)),
                ("unrestricted.pub", key("shell", 3))):
            p = self.keys / filename
            p.write_text(pub)
            p.chmod(0o600)
        self.wheels = self.root / "wheels"
        self.wheels.mkdir(mode=0o700)
        self.wheels.chmod(0o700)
        filename = "infra_mcp-0.6.0-py3-none-any.whl"
        wheel = self.wheels / filename
        wheel.write_bytes(b"fake-for-preflight-only")
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps({
            "schema": "infra-mcp-offline-wheels-v1",
            "runtime": filename,
            "wheels": [{"file": filename, "sha256":
                        hashlib.sha256(wheel.read_bytes()).hexdigest()}],
        }))
        self.manifest.chmod(0o600)
        self.expected = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        self.testroot = self.root / "isolated"
        self.testroot.mkdir()
        self.installer = LinuxAgentInstaller(self.bundle, self.keys, self.wheels,
                                             self.manifest, self.expected,
                                             root=self.testroot)

    def check(self):
        with patch.dict(os.environ, {"INFRA_MCP_INSTALL_TEST_MODE": "1"}):
            return self.installer.check()

    def test_fresh_preflight_no_side_effects(self):
        result = self.check()
        self.assertEqual(result["state"], "READY")
        self.assertEqual(result["roles"], ["admin", "observe", "unrestricted"])
        self.assertTrue(result["ssh_authorized_keys_force_command"])
        self.assertFalse(result["sudo_privileges_granted"])
        self.assertFalse(result["gateway_inventory_updated"])
        self.assertFalse(self.installer.opt.exists())

    def test_ssh_key_format_and_restricted_command(self):
        canonical = _ssh_ed25519(key("observe", 1).encode("ascii"))
        self.assertNotIn("observe", canonical)
        rule = _authorized_key(canonical)
        self.assertTrue(rule.startswith('restrict,command="'))
        self.assertIn("infra_mcp.agent serve", rule)
        self.assertIn(canonical, rule)
        self.assertNotIn("sudo", rule)

    def test_forbid_ssh_key_injection(self):
        invalid = (
            "ssh-rsa AAAABC", "ssh-ed25519 not-base64",
            key("observe", 1) + "\nfrom=\"*\" ssh-ed25519 AAA",
            key("arbitrary;unsafe", 1),
        )
        for value in invalid:
            with self.subTest(value=value[:20]), self.assertRaises(InstallError):
                _ssh_ed25519(value.encode())

    def test_reject_missing_or_extra_roles(self):
        (self.keys / "unrestricted.pub").unlink()
        with self.assertRaisesRegex(InstallError, "agent_public_key_set_mismatch"):
            self.check()

    def test_reject_duplicate_role_keys(self):
        p = self.keys / "admin.pub"
        p.write_text((self.keys / "observe.pub").read_text())
        with self.assertRaisesRegex(InstallError, "ssh_role_keys_must_be_distinct"):
            self.check()

    def test_refuse_profile_config_drift(self):
        path = self.bundle / "dispatcher.json"
        value = json.loads(path.read_text())
        value["shell_users"] = []
        path.write_text(json.dumps(value))
        with self.assertRaisesRegex(InstallError, "agent_profile_config_drift"):
            self.check()

    def test_refuse_existing_files(self):
        self.installer.etc.mkdir(parents=True)
        sentinel = self.installer.etc / "keep-existing"
        sentinel.write_text("do not remove")
        with self.assertRaisesRegex(InstallError, "existing_agent_installation_refused"):
            self.check()
        self.assertEqual(sentinel.read_text(), "do not remove")

    def test_freeze_keys_and_runtime_bytes(self):
        stage = self.root / "protected-simulation"
        stage.mkdir(mode=0o700)
        frozen_profile, frozen_keys, info = self.installer._freeze(stage)
        initial = frozen_keys["observe"]
        (self.keys / "observe.pub").write_text(key("changed", 4))
        self.assertEqual(_ssh_ed25519((stage / "keys/observe.pub").read_bytes()), initial)
        self.assertEqual(info["runtime"], "infra_mcp-0.6.0-py3-none-any.whl")

    def test_apply_is_never_allowed_under_a_mock_root(self):
        with self.assertRaisesRegex(InstallError, "real_root_required_to_activate"):
            self.installer.apply()


if __name__ == "__main__":
    unittest.main()
