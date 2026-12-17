"""Source/privacy gate tests without printing any matched secret or identifier."""
from __future__ import annotations

from pathlib import Path
import os
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.privacy_gate import inspect, markers_from


class PrivacyGateTests(unittest.TestCase):
    def test_reviewed_branding_asset_only(self):
        path = "assets/infra-mcp-logo.png"
        data = (Path(__file__).resolve().parents[1] / path).read_bytes()
        self.assertFalse(inspect(path, data, ()))
        self.assertEqual(inspect(path, data + b"x", ())["unapproved_binary_asset"], 1)
        self.assertEqual(inspect(path, b"text", ())["unapproved_binary_asset"], 1)
        self.assertEqual(inspect("assets/other.png", data, ())["binary_source_blob"], 1)
        self.assertEqual(inspect(path, data, ("infra-mcp-logo",))["private_infrastructure_marker"], 1)

    def test_owner_markers_required_for_release(self):
        with self.assertRaisesRegex(ValueError, "release_requires_external"):
            markers_from(None, release=True)

    def test_private_marker_not_echoed(self):
        value = "private-sample-id"
        hits = inspect("source", ("contains " + value).encode(), (value,))
        self.assertGreater(hits["private_infrastructure_marker"], 0)
        self.assertNotIn(value, str(hits))

    def test_nonexample_email_detected_without_exposing_text(self):
        address = "owner" + "@" + "internal" + ".invalid"
        hits = inspect("source", address.encode(), ())
        self.assertEqual(hits["nonexample_email"], 1)

    def test_nonexample_address_detected(self):
        private_address = ".".join(("10", "20", "30", "40"))
        hits = inspect("source", private_address.encode(), ())
        self.assertEqual(hits["literal_infrastructure_address"], 1)

    def test_documentation_addresses_allowed(self):
        address = ".".join(("192", "0", "2", "1"))
        hits = inspect("source", address.encode(), ())
        self.assertFalse(hits)

    def test_release_marker_file_must_be_owner_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "markers"
            path.write_text("only-test\n")
            if os.name == "posix":
                path.chmod(0o644)
                with self.assertRaisesRegex(ValueError, "owner_only"):
                    markers_from(path, release=True)
                path.chmod(0o600)
            self.assertEqual(markers_from(path, release=True), ("only-test",))


if __name__ == "__main__":
    unittest.main()
