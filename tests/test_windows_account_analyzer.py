import unittest

from automation.windows_account_analyzer.analyzer import (
    analyze_account_events,
)


class TestWindowsAccountAnalyzer(unittest.TestCase):

    def make_event(self, event_id, event_data=None):
        return {
            "event_id": event_id,
            "timestamp": "2026-12-01T10:00:00Z",
            "computer": "DC-01",
            "event_data": event_data or {
                "SubjectUserName": "admin",
                "TargetUserName": "alice",
            },
        }

    def test_special_privileges(self):
        findings = analyze_account_events([self.make_event(4672)])
        self.assertEqual(findings[0]["type"], "special_privileges_assigned")

    def test_user_account_created(self):
        findings = analyze_account_events([self.make_event(4720)])
        self.assertEqual(findings[0]["type"], "user_account_created")

    def test_global_group_membership(self):
        findings = analyze_account_events([self.make_event(4728)])
        self.assertEqual(
            findings[0]["type"], "global_group_membership_changed"
        )

    def test_local_group_membership(self):
        findings = analyze_account_events([self.make_event(4732)])
        self.assertEqual(
            findings[0]["type"], "local_group_membership_changed"
        )

    def test_account_lockout(self):
        findings = analyze_account_events([self.make_event(4740)])
        self.assertEqual(findings[0]["type"], "account_locked_out")

    def test_unrelated_event_ignored(self):
        self.assertEqual(
            analyze_account_events([self.make_event(4624)]), []
        )

    def test_invalid_input_list(self):
        with self.assertRaises(ValueError):
            analyze_account_events("invalid")

    def test_invalid_event_record(self):
        with self.assertRaises(ValueError):
            analyze_account_events(["invalid"])

    def test_missing_event_id_ignored(self):
        self.assertEqual(analyze_account_events([{}]), [])

    def test_invalid_event_id_ignored(self):
        event = self.make_event("4720")
        self.assertEqual(analyze_account_events([event]), [])

    def test_actor_and_target_extracted(self):
        findings = analyze_account_events([self.make_event(4720)])
        self.assertEqual(findings[0]["actor"], "admin")
        self.assertEqual(findings[0]["target"], "alice")

    def test_computer_preserved(self):
        findings = analyze_account_events([self.make_event(4720)])
        self.assertEqual(findings[0]["computer"], "DC-01")

    def test_original_event_preserved(self):
        event = self.make_event(4720)
        findings = analyze_account_events([event])
        self.assertEqual(findings[0]["original_event"], event)

    def test_non_dictionary_event_data(self):
        event = self.make_event(4720)
        event["event_data"] = None
        findings = analyze_account_events([event])
        self.assertEqual(findings[0]["actor"], "Unknown")

    def test_empty_events(self):
        self.assertEqual(analyze_account_events([]), [])


if __name__ == "__main__":
    unittest.main()
