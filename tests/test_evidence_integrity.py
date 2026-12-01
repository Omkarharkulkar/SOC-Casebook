import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from automation.evidence_integrity.verifier import main

from automation.evidence_integrity.verifier import (
    calculate_sha256,
    verify_manifest
)


class TestEvidenceIntegrity(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)
        self.evidence_file = self.directory / "evidence.txt"
        self.evidence_file.write_text("SOC evidence sample", encoding="utf-8")
        self.manifest_file = self.directory / "manifest.json"

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_manifest(self, entries):
        self.manifest_file.write_text(
            json.dumps({"files": entries}),
            encoding="utf-8"
        )

    def test_calculates_sha256(self):
        expected = hashlib.sha256(b"SOC evidence sample").hexdigest()
        self.assertEqual(calculate_sha256(self.evidence_file), expected)

    def test_matching_file(self):
        expected = calculate_sha256(self.evidence_file)
        self.write_manifest([{
            "path": "evidence.txt",
            "sha256": expected
        }])

        result = verify_manifest(self.manifest_file)
        self.assertEqual(result[0]["status"], "MATCH")

    def test_modified_file(self):
        self.write_manifest([{
            "path": "evidence.txt",
            "sha256": "0" * 64
        }])

        result = verify_manifest(self.manifest_file)
        self.assertEqual(result[0]["status"], "MISMATCH")

    def test_missing_file(self):
        self.write_manifest([{
            "path": "missing.txt",
            "sha256": "0" * 64
        }])

        result = verify_manifest(self.manifest_file)
        self.assertEqual(result[0]["status"], "MISSING")
        self.assertIsNone(result[0]["actual_sha256"])

    def test_empty_manifest(self):
        self.write_manifest([])
        self.assertEqual(verify_manifest(self.manifest_file), [])

    def test_rejects_non_object_manifest(self):
        self.manifest_file.write_text("[]", encoding="utf-8")

        with self.assertRaises(ValueError):
            verify_manifest(self.manifest_file)

    def test_rejects_invalid_entries(self):
        self.write_manifest(["invalid entry"])

        with self.assertRaises(ValueError):
            verify_manifest(self.manifest_file)

    def test_rejects_invalid_hash(self):
        self.write_manifest([{
            "path": "evidence.txt",
            "sha256": "invalid"
        }])

        with self.assertRaises(ValueError):
            verify_manifest(self.manifest_file)

    def test_rejects_missing_hash(self):
        self.write_manifest([{"path": "evidence.txt"}])

        with self.assertRaises(ValueError):
            verify_manifest(self.manifest_file)
    def test_cli_success(self):
        expected = calculate_sha256(self.evidence_file)
        self.write_manifest([{
            "path": "evidence.txt",
            "sha256": expected
        }])

        with patch("builtins.print"):
            self.assertEqual(main([str(self.manifest_file)]), 0)

    def test_cli_mismatch_exit_code(self):
        self.write_manifest([{
            "path": "evidence.txt",
            "sha256": "0" * 64
        }])

        with patch("builtins.print"):
            self.assertEqual(main([str(self.manifest_file)]), 2)

    def test_cli_invalid_manifest(self):
        self.manifest_file.write_text("invalid json", encoding="utf-8")

        with patch("sys.stderr"):
            self.assertEqual(main([str(self.manifest_file)]), 1)

if __name__ == "__main__":
    unittest.main()
