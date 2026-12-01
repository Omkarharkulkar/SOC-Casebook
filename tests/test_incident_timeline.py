import unittest
import json
import csv
import os
import tempfile

from automation.incident_timeline.timeline import (
    parse_timestamp,
    build_timeline,
    export_json,
    export_csv
)


class TestIncidentTimeline(unittest.TestCase):

    def test_timestamp_to_utc(self):
        result = parse_timestamp("2026-12-01T12:00:00+05:30")
        self.assertEqual(result.isoformat(), "2026-12-01T06:30:00+00:00")

    def test_invalid_timestamp(self):
        self.assertIsNone(parse_timestamp("invalid"))

    def test_missing_timestamp(self):
        self.assertIsNone(parse_timestamp(None))

    def test_chronological_sort(self):
        events = [
            {"timestamp": "2026-12-01T11:00:00Z", "event_id": "2"},
            {"timestamp": "2026-12-01T10:00:00Z", "event_id": "1"}
        ]

        result = build_timeline(events)

        self.assertEqual(
            result["timeline"][0]["event_id"], "1"
        )

    def test_invalid_timestamp_preserved(self):
        events = [
            {"timestamp": "invalid", "event_id": "1"}
        ]

        result = build_timeline(events)

        self.assertEqual(result["invalid_timestamp_events"], 1)
        self.assertEqual(len(result["events_without_valid_timestamps"]), 1)

    def test_empty_input(self):
        result = build_timeline([])
        self.assertEqual(result["total_events"], 0)

    def test_invalid_event(self):
        with self.assertRaises(ValueError):
            build_timeline(["invalid"])

    def test_invalid_input_type(self):
        with self.assertRaises(ValueError):
            build_timeline("invalid")

    def test_json_export(self):
        result = build_timeline([
            {"timestamp": "2026-12-01T10:00:00Z", "event_id": "1"}
        ])

        with tempfile.NamedTemporaryFile(delete=False) as temp:
            path = temp.name

        try:
            export_json(result, path)

            with open(path, encoding="utf-8") as file:
                data = json.load(file)

            self.assertEqual(data["total_events"], 1)
        finally:
            os.unlink(path)

    def test_csv_export(self):
        result = build_timeline([
            {
                "timestamp": "2026-12-01T10:00:00Z",
                "event_id": "1",
                "source": "Windows"
            }
        ])

        with tempfile.NamedTemporaryFile(delete=False) as temp:
            path = temp.name

        try:
            export_csv(result, path)

            with open(path, newline="", encoding="utf-8") as file:
                rows = list(csv.DictReader(file))

            self.assertEqual(rows[0]["event_id"], "1")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
