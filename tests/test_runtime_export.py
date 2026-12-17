"""Privacy and provenance tests for fresh-history public runtime exports."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.export_public_runtime import PUBLIC, ExportRefused, export


class RuntimeExportTests(unittest.TestCase):
    def test_history_free_explicit_source_set(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / "fresh"
            result = export(Path(__file__).resolve().parents[1], target)
            self.assertEqual(len(result["files"]), len(PUBLIC))
            self.assertFalse(result["git_history_included"])
            self.assertFalse(result["publication_certified"])
            self.assertFalse((target / ".git").exists())
            self.assertFalse((target / "docs").exists())
            self.assertFalse((target / ".github").exists())
            self.assertEqual(
                {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()},
                set(PUBLIC) | {"SOURCE_MANIFEST.json"})
            for entry in result["files"]:
                self.assertTrue((target / entry["path"]).is_file())
            self.assertEqual(json.loads((target / "SOURCE_MANIFEST.json").read_text()), result)
            if os.name == "posix":
                self.assertEqual(target.stat().st_mode & 0o777, 0o700)

    def test_release_cannot_skip_private_marker_gate(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / "refused"
            with self.assertRaises(ValueError):
                export(Path(__file__).resolve().parents[1], target, release=True)
            self.assertFalse(target.exists())

    def test_owner_private_marker_is_detected_without_disclosure(self):
        with tempfile.TemporaryDirectory() as work:
            marker = "synthetic-test-marker"
            markers = Path(work) / "private-markers"
            markers.write_text(marker + "\n")
            markers.chmod(0o600)
            fixture = Path(work) / "input"
            fixture.mkdir()
            (fixture / "LICENSE").write_text("marker=" + marker)
            with patch("scripts.export_public_runtime.PUBLIC", ("LICENSE",)):
                with self.assertRaises(ExportRefused) as error:
                    export(fixture, Path(work) / "refused", marker_path=markers, release=True)
            self.assertNotIn(marker, str(error.exception))
            self.assertFalse((Path(work) / "refused").exists())

    def test_no_overwrite_and_no_implicit_unknown_files(self):
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            source = work / "source"
            source.mkdir()
            (source / "LICENSE").write_text("Only synthetic public text.")
            (source / "secret-file.txt").write_text("Do not publish.")
            with patch("scripts.export_public_runtime.PUBLIC", ("LICENSE",)):
                output = work / "public"
                export(source, output)
                self.assertFalse((output / "secret-file.txt").exists())
                with self.assertRaises(ExportRefused):
                    export(source, output)


if __name__ == "__main__":
    unittest.main()
