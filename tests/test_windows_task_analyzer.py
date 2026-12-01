import unittest

from automation.windows_task_analyzer.analyzer import analyze_task_events


class TestWindowsTaskAnalyzer(unittest.TestCase):

    def setUp(self):
        self.event = {
            "event_id": 4698,
            "timestamp": "2026-12-01T10:30:00Z",
            "computer": "WORKSTATION-01",
            "event_data": {
                "SubjectUserName": "admin",
                "SubjectDomainName": "CORP",
                "SubjectLogonId": "0x1234",
                "TaskName": "\\ExampleTask",
                "TaskContent": "<Task></Task>",
            },
        }

    def test_extracts_created_task(self):
        result = analyze_task_events([self.event])[0]
        self.assertEqual(result["event_id"], 4698)
        self.assertEqual(result["activity"], "Scheduled task created")
        self.assertEqual(result["task_name"], "\\ExampleTask")

    def test_extracts_all_supported_event_types(self):
        events = [{"event_id": event_id} for event_id in (4698, 4699, 4700, 4701, 4702)]
        results = analyze_task_events(events)
        self.assertEqual(len(results), 5)

    def test_extracts_subject_account(self):
        result = analyze_task_events([self.event])[0]
        self.assertEqual(result["subject_user"], "admin")
        self.assertEqual(result["subject_domain"], "CORP")

    def test_extracts_task_content(self):
        result = analyze_task_events([self.event])[0]
        self.assertEqual(result["task_content"], "<Task></Task>")

    def test_extracts_timestamp_and_computer(self):
        result = analyze_task_events([self.event])[0]
        self.assertEqual(result["timestamp"], "2026-12-01T10:30:00Z")
        self.assertEqual(result["computer"], "WORKSTATION-01")

    def test_preserves_original_event(self):
        result = analyze_task_events([self.event])[0]
        self.assertIs(result["original_event"], self.event)

    def test_requires_analyst_review(self):
        self.assertTrue(analyze_task_events([self.event])[0]["review_required"])

    def test_ignores_unrelated_event(self):
        self.assertEqual(analyze_task_events([{"event_id": 4624}]), [])

    def test_handles_missing_fields(self):
        result = analyze_task_events([{"event_id": 4699}])[0]
        self.assertIsNone(result["task_name"])
        self.assertIsNone(result["subject_user"])

    def test_rejects_non_list_input(self):
        with self.assertRaises(ValueError):
            analyze_task_events(self.event)

    def test_rejects_non_dictionary_event(self):
        with self.assertRaises(ValueError):
            analyze_task_events(["invalid"])


if __name__ == "__main__":
    unittest.main()
