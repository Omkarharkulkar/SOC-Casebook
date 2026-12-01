import unittest

from automation.windows_auth_analyzer.analyzer import (
    analyze_authentication,
    parse_timestamp,
)


class TestWindowsAuthAnalyzer(unittest.TestCase):

    def make_event(self, event_id, timestamp, account="alice",
                   computer="WS-01"):
        return {
            "event_id": event_id,
            "timestamp": timestamp,
            "computer": computer,
            "event_data": {
                "TargetUserName": account
            },
        }

    def test_repeated_failed_logons(self):
        events = [
            self.make_event(
                4625, f"2026-12-01T10:0{i}:00Z"
            )
            for i in range(5)
        ]

        findings = analyze_authentication(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["type"], "repeated_failed_logons"
        )

    def test_below_failure_threshold(self):
        events = [
            self.make_event(
                4625, f"2026-12-01T10:0{i}:00Z"
            )
            for i in range(4)
        ]

        self.assertEqual(analyze_authentication(events), [])

    def test_success_after_failures(self):
        events = [
            self.make_event(4625, "2026-12-01T10:00:00Z"),
            self.make_event(4625, "2026-12-01T10:02:00Z"),
            self.make_event(4624, "2026-12-01T10:04:00Z"),
        ]

        findings = analyze_authentication(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["type"],
            "successful_logon_after_failures",
        )
        self.assertEqual(
            findings[0]["severity"], "high"
        )

    def test_success_outside_time_window(self):
        events = [
            self.make_event(4625, "2026-12-01T10:00:00Z"),
            self.make_event(4624, "2026-12-01T10:20:00Z"),
        ]

        self.assertEqual(analyze_authentication(events), [])

    def test_account_lockout(self):
        events = [
            self.make_event(4740, "2026-12-01T10:00:00Z")
        ]

        findings = analyze_authentication(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "account_lockout")

    def test_different_accounts_not_correlated(self):
        events = [
            self.make_event(
                4625, "2026-12-01T10:00:00Z", "alice"
            ),
            self.make_event(
                4624, "2026-12-01T10:01:00Z", "bob"
            ),
        ]

        self.assertEqual(analyze_authentication(events), [])

    def test_different_computers_not_correlated(self):
        events = [
            self.make_event(
                4625, "2026-12-01T10:00:00Z", computer="WS-01"
            ),
            self.make_event(
                4624, "2026-12-01T10:01:00Z", computer="WS-02"
            ),
        ]

        self.assertEqual(analyze_authentication(events), [])

    def test_invalid_timestamp_is_ignored_for_correlation(self):
        events = [
            self.make_event(4625, "invalid"),
            self.make_event(4624, "2026-12-01T10:01:00Z"),
        ]

        self.assertEqual(analyze_authentication(events), [])

    def test_invalid_event_list(self):
        with self.assertRaises(ValueError):
            analyze_authentication("invalid")

    def test_invalid_event_record(self):
        with self.assertRaises(ValueError):
            analyze_authentication(["invalid"])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            analyze_authentication([], failure_threshold=0)

    def test_invalid_window(self):
        with self.assertRaises(ValueError):
            analyze_authentication([], window_minutes=0)

    def test_parse_timestamp_utc(self):
        result = parse_timestamp("2026-12-01T10:00:00Z")

        self.assertIsNotNone(result)
        self.assertEqual(result.utcoffset().total_seconds(), 0)

    def test_parse_invalid_timestamp(self):
        self.assertIsNone(parse_timestamp("not-a-date"))


if __name__ == "__main__":
    unittest.main()
