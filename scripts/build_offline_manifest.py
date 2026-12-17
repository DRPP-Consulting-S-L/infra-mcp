"""Create a private, hash-pinned wheelhouse manifest for offline Infra MCP installs.

Usage:
  python scripts/build_offline_manifest.py --wheelhouse ./wheels \
      --runtime infra_mcp-0.9.0rc1-py3-none-any.whl \
      --output ./offline-runtime-manifest.json

This does not sign, publish or download anything. Trust requires independently
reviewing the artifacts and delivering the approved manifest digest out of band.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import zipfile

_SHA_LIMIT_BYTES = 100 * 1024 * 1024
_WHEEL_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,180}\.whl\Z")
_MAX_WHEELS = 40


class ManifestError(ValueError):
    pass


def sha256_file(path: Path) -> str:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or path.is_symlink()
            or info.st_size > _SHA_LIMIT_BYTES or info.st_size <= 0):
        raise ManifestError("unsafe_wheel_file")
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(data)
    return h.hexdigest()


def manifest_for(wheelhouse: Path, *, runtime: str) -> dict:
    wheelhouse = wheelhouse.absolute()
    if wheelhouse.is_symlink() or not wheelhouse.is_dir():
        raise ManifestError("wheelhouse_must_be_real_directory")
    if os.name == "posix" and stat.S_IMODE(wheelhouse.stat().st_mode) & 0o077:
        raise ManifestError("wheelhouse_must_be_owner_private")
    if not _WHEEL_NAME.fullmatch(runtime) or not runtime.startswith("infra_mcp-"):
        raise ManifestError("invalid_runtime_wheel_name")
    sources = sorted(wheelhouse.iterdir(), key=lambda p: p.name)
    if not 1 <= len(sources) <= _MAX_WHEELS:
        raise ManifestError("unexpected_wheel_count")
    entries = []
    for path in sources:
        if not _WHEEL_NAME.fullmatch(path.name):
            raise ManifestError("unreviewed_nonwheel_file")
        with zipfile.ZipFile(path) as archive:
            members = archive.namelist()
            if (not members or len(members) > 4096
                    or any(name.startswith("/") or ".." in Path(name).parts
                           for name in members)):
                raise ManifestError("unsafe_wheel_archive")
        entries.append({"file": path.name, "sha256": sha256_file(path)})
    if runtime not in {item["file"] for item in entries}:
        raise ManifestError("missing_runtime_wheel")
    return {"schema": "infra-mcp-offline-wheels-v1",
            "runtime": runtime, "wheels": entries}


def save_manifest(path: Path, manifest: dict) -> str:
    path = path.absolute()
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise FileExistsError("refuse_to_overwrite_manifest")
    data = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    old = os.umask(0o077)
    try:
        flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                if hasattr(os, "fchmod"):
                    os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
    finally:
        os.umask(old)
    return hashlib.sha256(data).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheelhouse", type=Path, required=True)
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        manifest = manifest_for(args.wheelhouse, runtime=args.runtime)
        digest = save_manifest(args.output, manifest)
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile):
        print("OFFLINE_MANIFEST_REJECTED", file=sys.stderr)
        return 2
    print(json.dumps({"status": "prepared_not_signed",
                      "wheel_count": len(manifest["wheels"]),
                      "manifest_sha256": digest,
                      "ready_for_review": True}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
