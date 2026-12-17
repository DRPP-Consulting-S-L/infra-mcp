"""Generic runtime regression tests — no private infrastructure or network use."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from infra_mcp.agent_dispatch import DispatchError, PROTOCOL_VERSION, dispatch
from infra_mcp.engine import OperationEngine
from infra_mcp.hosts import Host, Platform
from infra_mcp.policy import Action, Grant, Mode, authorize
from infra_mcp.store import StateStore


class GenericRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(self.sandbox.cleanup)
        self.store = StateStore(Path(self.sandbox.name) / "state.sqlite3",
                                secrets.token_bytes(32))
        self.addCleanup(self.store.close)
        self.node = Host(
            id="example-node", platform=Platform.LINUX,
            ssh_host="node.example.org", ssh_user="mcp-observer",
            admin_ssh_user="mcp-administrator",
            unrestricted_ssh_user="mcp-executor",
            execution_policy="universal",
        )
        self.engine = OperationEngine({self.node.id: self.node},
                                      self.store, transport=None)

    def test_host_and_principal_scoped_owner_grants(self):
        principal = "sample-subject"
        with self.assertRaises(PermissionError):
            self.engine.require(principal, self.node.id, Action.READ)
        self.store.issue_grant(principal, self.node.id, Mode.OBSERVE,
                               issued_by="approved-owner", lifetime=60)
        self.assertEqual(self.engine.require(principal, self.node.id, Action.READ),
                         self.node)
        for action in (Action.RECIPE, Action.ADMIN, Action.SHELL):
            with self.subTest(action=action), self.assertRaises(PermissionError):
                self.engine.require(principal, self.node.id, action)
        grant = self.store.issue_grant(principal, self.node.id, Mode.UNRESTRICTED,
                                       issued_by="approved-owner", lifetime=60)
        self.assertEqual(self.engine.require(principal, self.node.id, Action.SHELL),
                         self.node)
        with self.assertRaises(PermissionError):
            self.engine.require("different-principal", self.node.id, Action.SHELL)
        self.assertTrue(self.store.revoke_grant(grant, actor="approved-owner"))
        with self.assertRaises(PermissionError):
            self.engine.require(principal, self.node.id, Action.SHELL)
        self.assertTrue(self.store.verify_audit())

    def test_expired_grants_never_authorize_shell(self):
        grant = Grant("sample-subject", self.node.id, Mode.UNRESTRICTED,
                      datetime.now(timezone.utc) - timedelta(seconds=1))
        self.assertFalse(authorize(grant, authenticated_principal="sample-subject",
                                   target_host=self.node.id, action=Action.SHELL).allowed)

    def test_command_requires_a_dedicated_shell_identity(self):
        restricted = Host(
            id="restricted-node", platform=Platform.LINUX, ssh_host="safe.example.org",
            ssh_user="mcp-observer", execution_policy="universal")
        engine = OperationEngine({restricted.id: restricted}, self.store, transport=None)
        self.store.issue_grant("sample-subject", restricted.id, Mode.UNRESTRICTED,
                               issued_by="approved-owner", lifetime=60)
        with self.assertRaises(PermissionError):
            engine.require("sample-subject", restricted.id, Action.SHELL)
        self.assertTrue(self.store.verify_audit())

    @staticmethod
    def request(operation: str, arguments: dict | None = None) -> dict:
        return {"version": PROTOCOL_VERSION, "request_id": "a" * 32,
                "operation": operation, "arguments": arguments or {}}

    @staticmethod
    def profile() -> dict:
        return {
            "observe_users": ["mcp-observer"],
            "admin_users": ["mcp-administrator"],
            "managed_users": [],
            "shell_users": ["mcp-executor"],
            "read_roots": ["/srv/managed"],
            "write_roots": ["/srv/managed"],
            "recipes": {},
            "owner_recipes": {},
        }

    def test_agent_roles_cannot_bypass_unrestricted(self):
        config = self.profile()
        with patch("infra_mcp.agent_dispatch._dispatch_account",
                   return_value="mcp-observer"):
            observed = dispatch(self.request("capabilities"), config)["result"]
            self.assertTrue(observed["read"])
            self.assertFalse(observed["execute"])
            with self.assertRaisesRegex(DispatchError,
                                        "unrestricted_identity_not_enabled"):
                dispatch(self.request("execute", {"command": "printf test"}), config)
            with self.assertRaisesRegex(DispatchError,
                                        "admin_identity_not_enabled"):
                dispatch(self.request("write_file", {"path": "/srv/managed/a",
                                                     "data": ""}), config)

        with patch("infra_mcp.agent_dispatch._dispatch_account",
                   return_value="mcp-administrator"):
            admin = dispatch(self.request("capabilities"), config)["result"]
            self.assertTrue(admin["write"])
            self.assertFalse(admin["execute"])
            with self.assertRaises(DispatchError):
                dispatch(self.request("terminal_open", {}), config)

    def test_agent_allows_authorized_shell_with_no_command_allowlist(self):
        config = self.profile()
        with patch("infra_mcp.agent_dispatch._dispatch_account",
                   return_value="mcp-executor"), patch(
                   "infra_mcp.agent_dispatch._execute_command",
                   return_value={"exit_code": 0, "stdout": "PASS", "stderr": ""}) as run:
            state = dispatch(self.request("capabilities"), config)["result"]
            self.assertTrue(state["execute"])
            self.assertEqual(state["role"], "unrestricted")
            result = dispatch(self.request("execute", {"command": "printf test"}), config)
            self.assertEqual(result["result"]["stdout"], "PASS")
            run.assert_called_once_with("printf test", 90)

    def test_gateway_offline_requirement_keeps_mcp_oauth_dependencies(self):
        from infra_mcp.linux_gateway_installer import (
            InstallError, gateway_requirement)
        self.assertEqual(
            gateway_requirement("infra_mcp-0.9.0rc1-py3-none-any.whl"),
            "infra-mcp[gateway]==0.9.0rc1")
        for candidate in (
            "infra_mcp-0.9.0rc1.tar.gz",
            "infra_mcp-0.9.0rc1-py3-none-linux_x86_64.whl",
            "otherpkg-0.9.0rc1-py3-none-any.whl",
            "../infra_mcp-0.9.0rc1-py3-none-any.whl",
        ):
            with self.subTest(filename=candidate), self.assertRaises(InstallError):
                gateway_requirement(candidate)

    def test_operation_inventory_preserves_generic_capabilities(self):
        from infra_mcp.agent_dispatch import _OPERATIONS
        required = {
            "read_file", "write_file", "list_directory", "service_action",
            "service_logs", "system_info", "resource_usage", "docker_status",
            "execute", "capabilities",
            "transfer_upload_begin", "transfer_upload_chunk",
            "transfer_upload_commit", "transfer_download_info",
            "transfer_download_chunk",
            "terminal_open", "terminal_input", "terminal_read",
            "terminal_resize", "terminal_close",
        }
        self.assertFalse(required - set(_OPERATIONS))
        approved_operations = {
            "capabilities", "chmod", "delete_file", "docker_status",
            "execute", "list_directory", "list_processes", "list_services",
            "mkdir", "move", "probe_host", "process_action", "read_file",
            "resource_usage", "run_recipe", "service_action", "service_logs",
            "system_info", "terminal_close", "terminal_input", "terminal_open",
            "terminal_read", "terminal_resize", "transfer_download_chunk",
            "transfer_download_info", "transfer_upload_begin",
            "transfer_upload_cancel", "transfer_upload_chunk",
            "transfer_upload_commit", "transfer_upload_status",
            "workspace_control", "write_file",
        }
        self.assertEqual(set(_OPERATIONS), approved_operations)


@unittest.skipUnless(importlib.util.find_spec("mcp") is not None,
                     "gateway extra not installed")
class GatewayConstructionTests(unittest.TestCase):
    def test_resource_requires_https_and_separate_owner_authorization(self):
        from infra_mcp.oauth import IntrospectionVerifier
        from infra_mcp.remote import create_server, transport_security_for
        import secrets

        with self.assertRaises(ValueError):
            transport_security_for("http://mcp.example.org/mcp")
        sec = transport_security_for("https://mcp.example.org/mcp")
        self.assertTrue(sec.enable_dns_rebinding_protection)
        verifier = IntrospectionVerifier(
            endpoint="https://id.example.org/introspect",
            client_id="test-resource", client_secret="example-only-secret",
            issuer="https://id.example.org/realms/test",
            resource="https://mcp.example.org/mcp")
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory) / "state.sqlite3",
                               secrets.token_bytes(32))
            try:
                host = Host("example-node", Platform.LINUX, "node.example.org",
                            ssh_user="mcp-observer",
                            unrestricted_ssh_user="mcp-executor",
                            execution_policy="universal")
                engine = OperationEngine({"example-node": host}, store, transport=None)
                server = create_server(
                    engine, verifier, issuer=verifier.issuer,
                    resource=verifier.resource, owner_base_url="https://owner.example.org")
                self.assertIsNotNone(server)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
