import unittest

from automation.windows_service_analyzer.analyzer import analyze_service_events


class TestWindowsServiceAnalyzer(unittest.TestCase):

    def setUp(self):
        self.event = {
            "event_id": 4697,
            "timestamp": "2026-12-01T10:30:00Z",
            "computer": "SERVER-01",
            "event_data": {
                "SubjectUserName": "admin",
                "ServiceName": "ExampleService",
                "ServiceFileName": "C:\\Example\\service.exe",
                "ServiceType": "user mode service",
                "ServiceStartType": "auto start",
                "ServiceAccount": "LocalSystem",
            },
        }

    def test_extracts_security_event(self):
        result = analyze_service_events([self.event])[0]
        self.assertEqual(result["event_id"], 4697)
        self.assertEqual(result["service_name"], "ExampleService")

    def test_extracts_system_event(self):
        event = {"event_id": 7045}
        result = analyze_service_events([event])[0]
        self.assertEqual(result["activity"], "New service installed")

    def test_extracts_both_supported_event_ids(self):
        results = analyze_service_events([
            {"event_id": 4697}, {"event_id": 7045}
        ])
        self.assertEqual(len(results), 2)

    def test_extracts_service_path(self):
        result = analyze_service_events([self.event])[0]
        self.assertEqual(result["service_file_name"], "C:\\Example\\service.exe")

    def test_extracts_service_type_and_start_type(self):
        result = analyze_service_events([self.event])[0]
        self.assertEqual(result["service_type"], "user mode service")
        self.assertEqual(result["start_type"], "auto start")

    def test_extracts_account(self):
        result = analyze_service_events([self.event])[0]
        self.assertEqual(result["subject_user"], "admin")
        self.assertEqual(result["account"], "LocalSystem")

    def test_extracts_timestamp_and_computer(self):
        result = analyze_service_events([self.event])[0]
        self.assertEqual(result["timestamp"], "2026-12-01T10:30:00Z")
        self.assertEqual(result["computer"], "SERVER-01")

    def test_preserves_original_event(self):
        result = analyze_service_events([self.event])[0]
        self.assertIs(result["original_event"], self.event)

    def test_requires_review(self):
        self.assertTrue(analyze_service_events([self.event])[0]["review_required"])

    def test_ignores_unrelated_event(self):
        self.assertEqual(analyze_service_events([{"event_id": 4624}]), [])

    def test_handles_missing_fields(self):
        result = analyze_service_events([{"event_id": 4697}])[0]
        self.assertIsNone(result["service_name"])
        self.assertIsNone(result["service_file_name"])

    def test_rejects_invalid_input(self):
        with self.assertRaises(ValueError):
            analyze_service_events("invalid")

    def test_rejects_invalid_event(self):
        with self.assertRaises(ValueError):
            analyze_service_events([123])


if __name__ == "__main__":
    unittest.main()
