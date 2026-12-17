#!/usr/bin/env python3
"""Fail-closed source/history privacy gate for a future standalone release.

No detection rule ever prints matched content, hostnames, IPs, tokens or email.
Private infrastructure markers must be provided OUTSIDE the repository. A
scanner pass is not independent human review or permission to publish.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

TEXT_EXT = {".py", ".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".sh",
            ".conf", ".cfg", ".ini", ".service", ".pub"}
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4 = re.compile(r"(?<![A-Za-z0-9_.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9_.])")
SECRETS = (
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp_|github_pat_|sk-proj-|AKIA)[A-Za-z0-9_-]{12,}"),
    re.compile(r"\b(?:client_secret|api_key|password|token)\s*[=:]\s*['\"]?"
               r"(?=[A-Za-z0-9_.-]{24,})[A-Za-z0-9_.-]{24,}",
               re.IGNORECASE),
)
DOC_IP_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
MAX_TEXT = 1024 * 1024
# Only a reviewed, metadata-stripped branding asset may bypass text decoding.
# Any change requires a new review and digest; arbitrary images stay blocked.
APPROVED_BINARY_ASSETS = {
    "assets/infra-mcp-logo.png": "c1566df5dccc7e5b21c02568fe5a8056dcd320d42c0e535f0019840bdd9d7d97",
}


def markers_from(path: Path | None, *, release: bool) -> tuple[str, ...]:
    if path is None:
        if release:
            raise ValueError("release_requires_external_private_marker_file")
        return ()
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
        raise ValueError("invalid_private_marker_file")
    if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("private_marker_file_must_be_owner_only")
    lines = [x.strip().casefold() for x in path.read_text().splitlines()]
    filtered = tuple(x for x in lines if x and not x.startswith("#"))
    if release and not filtered:
        raise ValueError("empty_marker_file")
    if any(len(x) < 4 or len(x) > 256 for x in filtered):
        raise ValueError("invalid_private_marker")
    return filtered


def inspect(label: str, body: bytes, private_markers: tuple[str, ...]) -> Counter:
    results = Counter()
    if len(body) > MAX_TEXT:
        results["oversized_source_blob"] += 1
        return results
    if label in APPROVED_BINARY_ASSETS:
        if hashlib.sha256(body).hexdigest() != APPROVED_BINARY_ASSETS[label]:
            results["unapproved_binary_asset"] += 1
        for marker in private_markers:
            if marker in label.casefold():
                results["private_infrastructure_marker"] += 1
        return results
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        # This is source distribution review, not a binary artifact scanner.
        results["binary_source_blob"] += 1
        return results
    lowered = (label + "\n" + text).casefold()
    for marker in private_markers:
        if marker in lowered:
            results["private_infrastructure_marker"] += 1
    for match in EMAIL.finditer(text):
        domain = match.group(0).rsplit("@", 1)[1].lower()
        known_system_sender = match.group(0).lower() == "noreply@github.com"
        if (not known_system_sender
                and domain not in ("example.com", "example.org", "example.net",
                                   "users.noreply.github.com", "noreply.github.com")):
            results["nonexample_email"] += 1
    for match in IPV4.finditer(text):
        try:
            address = ipaddress.IPv4Address(match.group())
        except ipaddress.AddressValueError:
            continue
        if (not address.is_loopback and not address.is_unspecified
                and not any(address in block for block in DOC_IP_NETWORKS)):
            results["literal_infrastructure_address"] += 1
    for expression in SECRETS:
        count = len(expression.findall(text))
        if count:
            results["possible_credential"] += count
    return results


def _git(root: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   stderr=subprocess.DEVNULL, timeout=90)


def scan(root: Path, private_markers: tuple[str, ...], *, history: bool) -> tuple[Counter, int]:
    root = root.resolve(strict=True)
    totals = Counter()
    examined = 0
    if history:
        # Enumerate all locally fetched refs/blobs, not only HEAD.
        hashes: dict[str, set[str]] = {}
        for line in _git(root, "rev-list", "--objects", "--all").decode("utf-8").splitlines():
            sha, _, name = line.partition(" ")
            if re.fullmatch(r"[0-9a-f]{40,64}", sha):
                hashes.setdefault(sha, set()).add(name)
        for sha, names in hashes.items():
            if _git(root, "cat-file", "-t", sha).strip() != b"blob":
                continue
            data = _git(root, "cat-file", "-p", sha)
            label = next(iter(names)) if len(names) == 1 else "git-blob"
            if label not in APPROVED_BINARY_ASSETS:
                label = "git-blob"
            totals.update(inspect(label, data, private_markers))
            for name in names:
                if name:
                    totals.update(inspect("git-filename", name.encode("utf-8"), private_markers))
            examined += 1
        # Include commit messages; author/committer addresses are deliberately
        # reviewed separately so GitHub's normal noreply identities are allowed.
        messages = _git(root, "log", "--all", "--format=%B").split(b"\n\n")
        for message in messages:
            if message:
                totals.update(inspect("git-commit-message", message, private_markers))
                examined += 1
        for line in _git(root, "for-each-ref", "--format=%(refname)").splitlines():
            totals.update(inspect("git-ref-name", line, private_markers))
        # Author identity may expose an internal mail domain even when no
        # file contains that domain. Allow only standard GitHub noreply emails.
        for line in _git(root, "log", "--all", "--format=%ae%n%ce").decode().splitlines():
            domain = line.rsplit("@", 1)[-1].lower()
            github_system_sender = line.strip().lower() == "noreply@github.com"
            if "@" in line and not github_system_sender and domain not in (
                    "users.noreply.github.com", "noreply.github.com",
                    "example.com", "example.org", "example.net"):
                totals["nonexample_commit_email"] += 1
    else:
        for name in _git(root, "ls-files", "-z").split(b"\x00"):
            if not name:
                continue
            relative = Path(name.decode("utf-8"))
            path = root / relative
            if path.is_symlink() or not path.is_file():
                totals["unsafe_source_path"] += 1
                continue
            if (relative.as_posix() not in APPROVED_BINARY_ASSETS
                    and relative.suffix not in TEXT_EXT
                    and relative.name not in (".gitignore", "LICENSE", "install.sh")):
                totals["unrecognized_source_type"] += 1
                continue
            totals.update(inspect(str(relative), path.read_bytes(), private_markers))
            examined += 1
    return totals, examined


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("."))
    parser.add_argument("--private-markers", type=Path)
    parser.add_argument("--history", action="store_true")
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args(argv)
    try:
        marks = markers_from(args.private_markers, release=args.release)
        results, count = scan(args.source, marks, history=args.history)
    except (ValueError, OSError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired, UnicodeDecodeError):
        print("PRIVACY_GATE_REFUSED: invalid input or incomplete Git history",
              file=sys.stderr)
        return 2
    print("PRIVACY_GATE", "PASS" if not results else "REJECTED",
          "objects_scanned", count,
          "finding_categories", dict(sorted(results.items())))
    if args.release and not args.history:
        print("PRIVACY_GATE_REFUSED: release requires full-history scan", file=sys.stderr)
        return 2
    return 0 if not results else 1


if __name__ == "__main__":
    raise SystemExit(main())
