import unittest

from automation.windows_powershell_analyzer.analyzer import analyze_powershell_events


class TestPowerShellAnalyzer(unittest.TestCase):

    def setUp(self):
        self.event = {
            "event_id": 4104,
            "timestamp": "2026-12-01T10:30:00Z",
            "computer": "WORKSTATION-01",
            "event_data": {
                "User": "CORP\\analyst",
                "ScriptBlockId": "abc-123",
                "MessageNumber": "1",
                "MessageTotal": "1",
                "ScriptBlockText": "Get-Process",
            },
        }

    def test_extracts_event_4104(self):
        result = analyze_powershell_events([self.event])[0]
        self.assertEqual(result["event_id"], 4104)
        self.assertEqual(result["activity"], "PowerShell Script Block Logging")

    def test_extracts_event_4103(self):
        result = analyze_powershell_events([{"event_id": 4103}])[0]
        self.assertEqual(result["activity"], "PowerShell Module Logging")

    def test_extracts_script_content(self):
        result = analyze_powershell_events([self.event])[0]
        self.assertEqual(result["script_content"], "Get-Process")

    def test_extracts_script_block_id(self):
        result = analyze_powershell_events([self.event])[0]
        self.assertEqual(result["script_block_id"], "abc-123")

    def test_extracts_message_fragment_details(self):
        result = analyze_powershell_events([self.event])[0]
        self.assertEqual(result["message_number"], "1")
        self.assertEqual(result["message_total"], "1")

    def test_extracts_user_and_computer(self):
        result = analyze_powershell_events([self.event])[0]
        self.assertEqual(result["user"], "CORP\\analyst")
        self.assertEqual(result["computer"], "WORKSTATION-01")

    def test_extracts_timestamp(self):
        self.assertEqual(
            analyze_powershell_events([self.event])[0]["timestamp"],
            "2026-12-01T10:30:00Z",
        )

    def test_preserves_original_event(self):
        self.assertIs(
            analyze_powershell_events([self.event])[0]["original_event"],
            self.event,
        )

    def test_requires_review(self):
        self.assertTrue(analyze_powershell_events([self.event])[0]["review_required"])

    def test_ignores_unrelated_event(self):
        self.assertEqual(analyze_powershell_events([{"event_id": 4624}]), [])

    def test_handles_missing_fields(self):
        result = analyze_powershell_events([{"event_id": 4104}])[0]
        self.assertIsNone(result["script_content"])
        self.assertIsNone(result["user"])

    def test_supports_alternate_event_keys(self):
        event = {"EventID": 4103, "Computer": "SERVER-02", "EventData": {"Payload": "module data"}}
        result = analyze_powershell_events([event])[0]
        self.assertEqual(result["computer"], "SERVER-02")
        self.assertEqual(result["script_content"], "module data")

    def test_rejects_non_list(self):
        with self.assertRaises(ValueError):
            analyze_powershell_events(self.event)

    def test_rejects_invalid_event(self):
        with self.assertRaises(ValueError):
            analyze_powershell_events(["invalid"])


if __name__ == "__main__":
    unittest.main()
