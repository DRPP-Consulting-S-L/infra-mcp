import json
import os
from pathlib import Path
import tempfile
import unittest

from infra_mcp.agent_profile import AgentProfile
from infra_mcp.setup_wizard import build_files, https_url, save_bundle


class PublicSetupTests(unittest.TestCase):
    def test_https_necessary(self):
        with self.assertRaises(ValueError):
            https_url("http://mcp.example.org/mcp", path="/mcp")
        self.assertEqual(https_url("https://mcp.example.org/mcp", path="/mcp"),
                         "https://mcp.example.org/mcp")

    def test_agent_permissions_are_explicit(self):
        profile = AgentProfile.from_dict({
            "schema": "infra-mcp-agent-profile-v1",
            "host_id": "test-machine",
            "platform": "linux",
            "ssh_host": "node.example.org",
            "ssh_port": 22,
            "observe_user": "mcp-observe",
            "admin_user": "mcp-admin",
            "unrestricted_user": "mcp-shell",
            "read_roots": ["/srv/managed"],
            "write_roots": ["/srv/managed"],
            "read_services": [],
            "admin_services": [],
        })
        files = build_files("Agent", None, None, profile)
        self.assertEqual(json.loads(files["gateway-host.json"])["execution_policy"], "universal")
        self.assertIn("mcp-shell", json.loads(files["dispatcher.json"])["shell_users"])

    def test_private_gateway_bundle_and_unique_secrets(self):
        settings = {
            "INFRA_MCP_OAUTH_ISSUER": "https://id.example.org",
            "INFRA_MCP_RESOURCE_URL": "https://mcp.example.org/mcp",
            "INFRA_MCP_OWNER_BASE_URL": "https://owner.example.org",
            "INFRA_MCP_INTROSPECTION_URL": "https://id.example.org/introspect",
            "INFRA_MCP_INTROSPECTION_CLIENT_ID": "resource",
            "INFRA_MCP_INTROSPECTION_CLIENT_SECRET": "test-secret-not-real",
            "INFRA_MCP_OWNER_OIDC_CLIENT_ID": "owner",
            "INFRA_MCP_OWNER_OIDC_CLIENT_SECRET": "test-owner-secret-not-real",
            "INFRA_MCP_OWNER_SUBJECT": "owner-test",
        }
        files = build_files("Gateway", settings, {"ingress": "Existing HTTPS reverse proxy"}, None)
        self.assertEqual(len(files["audit.key"]), 32)
        self.assertNotEqual(files["audit.key"], build_files("Gateway", settings,
                            {"ingress": "Existing HTTPS reverse proxy"}, None)["audit.key"])
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "setup"
            save_bundle(target, files)
            if os.name == "posix":
                self.assertEqual(target.stat().st_mode & 0o777, 0o700)
                self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in target.iterdir()))
            with self.assertRaises(FileExistsError):
                save_bundle(target, files)


if __name__ == "__main__":
    unittest.main()
