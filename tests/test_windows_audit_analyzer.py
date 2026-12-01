import unittest

from automation.windows_audit_analyzer.analyzer import analyze_audit_events


class TestWindowsAuditAnalyzer(unittest.TestCase):

    def setUp(self):
        self.event = {
            "event_id": 4719,
            "timestamp": "2026-12-01T10:30:00Z",
            "computer": "WORKSTATION-01",
            "event_data": {
                "SubjectUserName": "admin",
                "SubjectDomainName": "CORP",
                "SubjectLogonId": "0x1234",
                "CategoryId": "Account Logon",
                "SubcategoryId": "Credential Validation",
                "AuditPolicyChanges": "Success added",
            },
        }

    def test_extracts_event_details(self):
        result = analyze_audit_events([self.event])[0]
        self.assertEqual(result["event_id"], 4719)
        self.assertEqual(result["subject_user"], "admin")
        self.assertEqual(result["subject_domain"], "CORP")
        self.assertEqual(result["category"], "Account Logon")
        self.assertEqual(result["review_required"], True)

    def test_preserves_original_event(self):
        result = analyze_audit_events([self.event])[0]
        self.assertIs(result["original_event"], self.event)

    def test_extracts_timestamp_and_computer(self):
        result = analyze_audit_events([self.event])[0]
        self.assertEqual(result["timestamp"], "2026-12-01T10:30:00Z")
        self.assertEqual(result["computer"], "WORKSTATION-01")

    def test_ignores_unrelated_event(self):
        event = {"event_id": 4624}
        self.assertEqual(analyze_audit_events([event]), [])

    def test_handles_empty_event_list(self):
        self.assertEqual(analyze_audit_events([]), [])

    def test_handles_missing_event_data(self):
        event = {"event_id": 4719}
        result = analyze_audit_events([event])[0]
        self.assertIsNone(result["subject_user"])
        self.assertIsNone(result["changes"])

    def test_handles_invalid_event_data_type(self):
        event = {"event_id": 4719, "event_data": "invalid"}
        result = analyze_audit_events([event])[0]
        self.assertIsNone(result["subject_user"])

    def test_supports_alternate_event_keys(self):
        event = {
            "EventID": 4719,
            "TimeCreated": "2026-12-01T10:30:00Z",
            "Computer": "SERVER-01",
            "EventData": {"SubjectUserName": "operator"},
        }
        result = analyze_audit_events([event])[0]
        self.assertEqual(result["computer"], "SERVER-01")
        self.assertEqual(result["subject_user"], "operator")

    def test_rejects_non_list_input(self):
        with self.assertRaises(ValueError):
            analyze_audit_events(self.event)

    def test_rejects_non_dictionary_event(self):
        with self.assertRaises(ValueError):
            analyze_audit_events([self.event, "invalid"])


if __name__ == "__main__":
    unittest.main()
