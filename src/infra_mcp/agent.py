"""Portable SSH forced-command agent with explicit enrollment plan.

No unauthenticated listener, implicit sudo, owner approval bypass or automatic
installation. Run under each owner's pre-provisioned SSH OS identity.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import os

from .agent_profile import AgentProfile
from . import agent_dispatch as remote_dispatch


def _generate(source: Path, destination: Path, python: str,
              config_path: str | None = None) -> None:
    profile = AgentProfile.from_path(source)
    outputs = {
        "dispatcher.json": json.dumps(profile.dispatcher_config(), indent=2, sort_keys=True) + "\n",
        "gateway-host.json": json.dumps(profile.catalog_host(), indent=2, sort_keys=True) + "\n",
        "sshd-match.conf": profile.sshd_stanza(python, config_path),
        "INSTALL.txt": (
            "Universal agent enrollment - review these files; nothing was installed.\n"
            "1. Install a pinned infra-mcp package in a local Python venv.\n"
            "2. Create the three distinct SSH accounts, if configured.\n"
            "3. Provision their owner-approved SSH public keys independently.\n"
            "4. Install dispatcher.json as root/admin-owned, not user-writable.\n"
            "5. Review and install OpenSSH Match ForceCommand rules.\n"
            "6. Validate sshd configuration before reload; retain emergency access.\n"
            "7. Pin the SSH host key and review gateway-host.json before adding it.\n"
            "8. Verify read/admin/unrestricted modes with separate owner grants.\n"
            "On Windows, verify OpenSSH Match support and Administrators key paths.\n"
            "On macOS, use OpenSSH and launchd for system services.\n"
            "No service, key, ACL, live inventory, or owner grant was altered.\n"
        ),
    }
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name, content in outputs.items():
        path = destination / name
        with path.open("x", encoding="utf-8") as stream:
            stream.write(content)
        path.chmod(0o600)
    print(json.dumps({"state": "prepared", "platform": profile.platform.value,
                      "host": profile.host_id, "directory": str(destination),
                      "files": sorted(outputs), "applied": False}, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    serve = sub.add_parser("serve", help="One JSON request over SSH forced-command stdio")
    serve.add_argument("--config", type=Path, help="Owner-pinned dispatcher path")
    broker = sub.add_parser("broker", help="Internal user-local terminal broker")
    broker.add_argument("--root", required=True, type=Path)
    gen = sub.add_parser("generate", help="Render enrollment; no changes applied")
    gen.add_argument("--profile", required=True, type=Path)
    gen.add_argument("--output", required=True, type=Path)
    gen.add_argument("--python", required=True)
    gen.add_argument("--config-path", help="Target absolute dispatcher path (optional)")
    installer = sub.add_parser("install", help="Owner-only, checkpointed SSH agent installation")
    installer.add_argument("--bundle", required=True, type=Path)
    installer.add_argument("--config", required=True, type=Path)
    installer.add_argument("--sshd-config", required=True, type=Path)
    installer.add_argument("--sshd-bin", required=True)
    installer.add_argument("--checkpoints", required=True, type=Path)
    installer.add_argument("--expected-config-sha256")
    installer.add_argument("--activate", action="store_true",
                           help="Reload SSH daemon after successful validation")
    undo = sub.add_parser("rollback", help="Restore one exact installation checkpoint")
    undo.add_argument("--checkpoint", required=True, type=Path)
    undo.add_argument("--activate", action="store_true")
    options = parser.parse_args(argv)
    if options.action == "install":
        from .agent_installer import install
        receipt = install(options.bundle, options.config, options.sshd_config,
                          options.sshd_bin, options.checkpoints,
                          activate=options.activate,
                          expected_config_sha256=options.expected_config_sha256)
        print(json.dumps(receipt, sort_keys=True))
        return 0
    if options.action == "rollback":
        from .agent_installer import rollback
        print(json.dumps(rollback(options.checkpoint, activate=options.activate),
                         sort_keys=True))
        return 0
    if options.action == "broker":
        from .agent_sessions import serve_broker
        return serve_broker(options.root)
    if options.action == "serve":
        if options.config is not None:
            selected = options.config
            if not selected.is_absolute() or selected.is_symlink() or not selected.is_file():
                parser.error("config must be an existing regular absolute file")
            os.environ["INFRA_MCP_DISPATCH_CONFIG"] = str(selected)
        return remote_dispatch.main()
    _generate(options.profile, options.output, options.python, options.config_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
