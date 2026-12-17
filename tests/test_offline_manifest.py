"""Offline distribution manifest integrity tests (no remote operations)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.build_offline_manifest import ManifestError, manifest_for, save_manifest


def wheel(root: Path, filename: str) -> Path:
    path = root / filename
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as target:
        target.writestr("infra_mcp/__init__.py", '__version__ = "0.9.0rc1"')
        target.writestr("infra_mcp-0.9.0rc1.dist-info/WHEEL",
                        "Wheel-Version: 1.0\nGenerator: tests\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    return path


class OfflineWheelhouseManifestTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.wheels = self.root / "wheels"
        self.wheels.mkdir(mode=0o700)
        self.wheels.chmod(0o700)
        self.runtime = "infra_mcp-0.9.0rc1-py3-none-any.whl"
        self.wheel = wheel(self.wheels, self.runtime)

    def test_manifest_hashes_exact_artifact_bytes(self):
        document = manifest_for(self.wheels, runtime=self.runtime)
        self.assertEqual(document["runtime"], self.runtime)
        self.assertEqual(document["schema"], "infra-mcp-offline-wheels-v1")
        self.assertEqual(document["wheels"][0]["sha256"],
                         hashlib.sha256(self.wheel.read_bytes()).hexdigest())
        result = self.root / "manifest.json"
        checksum = save_manifest(result, document)
        self.assertEqual(checksum, hashlib.sha256(result.read_bytes()).hexdigest())
        self.assertEqual(json.loads(result.read_text()), document)
        if os.name == "posix":
            self.assertEqual(result.stat().st_mode & 0o777, 0o600)

    def test_existing_manifest_cannot_be_overwritten(self):
        destination = self.root / "manifest.json"
        save_manifest(destination, manifest_for(self.wheels, runtime=self.runtime))
        before = destination.read_bytes()
        with self.assertRaises(FileExistsError):
            save_manifest(destination, {"wheels": []})
        self.assertEqual(destination.read_bytes(), before)

    def test_extra_file_causes_fail_closed(self):
        (self.wheels / "private.env").write_text("test")
        with self.assertRaises(ManifestError):
            manifest_for(self.wheels, runtime=self.runtime)

    def test_unlisted_runtime_causes_fail_closed(self):
        with self.assertRaises(ManifestError):
            manifest_for(self.wheels, runtime="infra_mcp-0.8.0-py3-none-any.whl")

    def test_symlink_and_invalid_zip_rejected(self):
        second = self.wheels / "unexpected-0.1-py3-none-any.whl"
        second.write_bytes(b"not-a-wheel")
        with self.assertRaises(zipfile.BadZipFile):
            manifest_for(self.wheels, runtime=self.runtime)
        second.unlink()
        if hasattr(os, "symlink"):
            try:
                second.symlink_to(self.wheel)
            except (OSError, NotImplementedError):
                return
            with self.assertRaises(ManifestError):
                manifest_for(self.wheels, runtime=self.runtime)


if __name__ == "__main__":
    unittest.main()
