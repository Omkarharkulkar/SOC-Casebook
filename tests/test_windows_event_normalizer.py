import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from automation.windows_event_normalizer.normalizer import main
from automation.windows_event_normalizer.normalizer import (
    normalize_event,
    normalize_events,
    export_json
)


class TestWindowsEventNormalizer(unittest.TestCase):

    def setUp(self):
        self.event = {
            "System": {
                "Provider": {"Name": "Microsoft-Windows-Security-Auditing"},
                "EventID": 4624,
                "TimeCreated": {
                    "SystemTime": "2026-12-01T10:30:00.000Z"
                },
                "Computer": "WORKSTATION-01",
                "Channel": "Security",
                "EventRecordID": 12345
            },
            "EventData": {
                "TargetUserName": "analyst",
                "LogonType": "2"
            }
        }

    def test_normalizes_event_fields(self):
        result = normalize_event(self.event)

        self.assertEqual(result["event_id"], 4624)
        self.assertEqual(result["computer"], "WORKSTATION-01")
        self.assertEqual(result["channel"], "Security")
        self.assertEqual(result["provider"], "Microsoft-Windows-Security-Auditing")
        self.assertEqual(result["event_record_id"], 12345)

    def test_preserves_event_data(self):
        result = normalize_event(self.event)
        self.assertEqual(result["event_data"]["LogonType"], "2")

    def test_handles_missing_optional_fields(self):
        result = normalize_event({})
        self.assertIsNone(result["event_id"])
        self.assertIsNone(result["computer"])
        self.assertEqual(result["event_data"], {})

    def test_normalizes_multiple_events(self):
        result = normalize_events([self.event, {}])
        self.assertEqual(len(result), 2)

    def test_handles_empty_event_list(self):
        self.assertEqual(normalize_events([]), [])

    def test_rejects_non_list_input(self):
        with self.assertRaises(ValueError):
            normalize_events(self.event)

    def test_rejects_non_dictionary_event(self):
        with self.assertRaises(ValueError):
            normalize_event("invalid")

    def test_rejects_invalid_system(self):
        with self.assertRaises(ValueError):
            normalize_event({"System": "invalid"})

    def test_rejects_invalid_event_data(self):
        with self.assertRaises(ValueError):
            normalize_event({"EventData": "invalid"})

    def test_exports_json(self):
        records = normalize_events([self.event])

        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = Path(temp_dir) / "normalized.json"
            export_json(records, output_file)

            with open(output_file, encoding="utf-8") as file:
                saved = json.load(file)

        self.assertEqual(saved, records)

    def test_rejects_invalid_export_input(self):
        with self.assertRaises(ValueError):
            export_json({}, "unused.json")
    def test_cli_success(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            input_file = Path(temp_dir) / "input.json"
            output_file = Path(temp_dir) / "output.json"

            input_file.write_text(
                json.dumps([self.event]),
                encoding="utf-8"
            )

            with patch("builtins.print"):
                result = main([
                    str(input_file),
                    "-o",
                    str(output_file)
                ])

            self.assertEqual(result, 0)
            self.assertTrue(output_file.exists())

    def test_cli_invalid_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            input_file = Path(temp_dir) / "invalid.json"
            input_file.write_text("{invalid", encoding="utf-8")

            with patch("sys.stderr"):
                self.assertEqual(main([str(input_file)]), 1)

    def test_cli_missing_input(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            input_file = Path(temp_dir) / "missing.json"

            with patch("sys.stderr"):
                self.assertEqual(main([str(input_file)]), 1)

if __name__ == "__main__":
    unittest.main()
