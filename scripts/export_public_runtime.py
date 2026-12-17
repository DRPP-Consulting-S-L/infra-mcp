"""Export a history-free, allowlisted Infra MCP runtime source candidate.

This produces a new directory containing only independently reviewed, generic
source files. It NEVER copies .git, deployment data, operator configuration,
internal history or caches. An offline review and external release signing
remain mandatory after export.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys

if __package__:
    from .privacy_gate import inspect, markers_from
else:
    from privacy_gate import inspect, markers_from

MODULES = (
    "__init__", "agent", "agent_dispatch", "agent_installer",
    "agent_log_exports", "agent_profile", "agent_sessions", "engine",
    "git_policy", "git_sync_client", "hosts", "linux_agent_installer",
    "linux_gateway_installer", "live_catalog", "oauth", "owner",
    "owner_web", "policy", "recipes", "remote", "remote_dispatch",
    "serve", "serve_owner", "setup_wizard", "ssh_probe", "stdio", "store",
    "transfer_chunks", "transport", "trusted_development", "workspace",
)
TESTS = (
    "test_linux_agent_installer", "test_linux_gateway_installer",
    "test_offline_manifest", "test_privacy_gate", "test_public_setup",
    "test_runtime_generic", "test_runtime_export",
)
PUBLIC = (
    "LICENSE", "README.md", "SECURITY.md", "RELEASE-GATES.md",
    "NOTICE.md", "COMMERCIAL-LICENSE.md", "assets/infra-mcp-logo.png",
    "install.sh", "pyproject.toml",
    "scripts/build_offline_manifest.py", "scripts/privacy_gate.py",
    *(f"src/infra_mcp/{name}.py" for name in MODULES),
    *(f"tests/{name}.py" for name in TESTS),
)


class ExportRefused(RuntimeError):
    pass


def export(root: Path, destination: Path, *,
           marker_path: Path | None = None, release: bool = False) -> dict:
    root = root.resolve(strict=True)
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise ExportRefused("destination_exists")
    if not destination.parent.is_dir() or destination.parent.is_symlink():
        raise ExportRefused("invalid_destination_parent")
    marker_values = markers_from(marker_path, release=release)
    staged: dict[str, bytes] = {}
    problems: list[dict] = []
    for relative in PUBLIC:
        path = root / relative
        if path.is_symlink() or not path.is_file():
            raise ExportRefused("missing_or_symlinked_allowlisted_source")
        if path.stat().st_size > 1024 * 1024:
            raise ExportRefused("source_file_too_large")
        data = path.read_bytes()
        findings = inspect(relative, data, marker_values)
        if findings:
            # NEVER expose matched hostnames, credentials or surrounding text.
            problems.append({"file": relative, "categories": sorted(findings)})
        staged[relative] = data
    if problems:
        raise ExportRefused("privacy_scan_rejected:" + json.dumps(problems))
    manifest = {
        "schema": "infra-mcp-generic-runtime-export-v1",
        "package": "infra-mcp",
        "version": "0.9.0rc1",
        "git_history_included": False,
        "publication_certified": False,
        "private_marker_gate_passed": bool(release),
        "files": [
            {"path": name, "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in sorted(staged.items())
        ],
    }
    old_mask = os.umask(0o077)
    try:
        destination.mkdir(mode=0o700)
        destination.chmod(0o700)
        try:
            for name, data in sorted(staged.items()):
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                target.write_bytes(data)
                target.chmod(0o600)
            target = destination / "SOURCE_MANIFEST.json"
            target.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
            target.chmod(0o600)
        except BaseException:
            shutil.rmtree(destination)
            raise
    finally:
        os.umask(old_mask)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("."))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--private-markers", type=Path)
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = export(args.source, args.output,
                        marker_path=args.private_markers,
                        release=args.release)
    except (OSError, ValueError, ExportRefused):
        print("PUBLIC_RUNTIME_EXPORT_REFUSED", file=sys.stderr)
        return 2
    print(json.dumps({
        "status": "review_candidate_only",
        "file_count": len(result["files"]),
        "source_history_copied": False,
        "release_certified": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
