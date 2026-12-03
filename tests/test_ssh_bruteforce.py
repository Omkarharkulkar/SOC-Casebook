import unittest
from datetime import datetime, timedelta, timezone

from minisoc.detection.ssh_bruteforce import detect_ssh_brute_force
from minisoc.normalizer.ssh_parser import parse_file


BASE = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)


def make_event(seconds, source_ip="192.0.2.10", event_type="failed_password"):
    timestamp = BASE + timedelta(seconds=seconds)
    return {
        "event_type": event_type,
        "source_ip": source_ip,
        "timestamp_utc": timestamp.isoformat(),
    }


class TestSSHBruteForceDetection(unittest.TestCase):

    def test_five_failures_within_five_minutes_alert(self):
        events = [make_event(seconds) for seconds in (0, 60, 120, 180, 300)]

        alerts = detect_ssh_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SSH-BRUTE-FORCE-001")
        self.assertEqual(alerts[0]["source_ip"], "192.0.2.10")
        self.assertEqual(alerts[0]["event_count"], 5)
        self.assertEqual(alerts[0]["severity"], "high")

    def test_four_failures_do_not_alert(self):
        events = [make_event(seconds) for seconds in (0, 60, 120, 180)]

        self.assertEqual(detect_ssh_brute_force(events), [])

    def test_failures_spanning_more_than_five_minutes_do_not_alert(self):
        events = [make_event(seconds) for seconds in (0, 75, 150, 225, 301)]

        self.assertEqual(detect_ssh_brute_force(events), [])

    def test_sources_are_counted_independently(self):
        events = [
            make_event(0, "192.0.2.10"),
            make_event(30, "192.0.2.11"),
            make_event(60, "192.0.2.10"),
            make_event(90, "192.0.2.11"),
            make_event(120, "192.0.2.10"),
            make_event(150, "192.0.2.11"),
            make_event(180, "192.0.2.10"),
            make_event(210, "192.0.2.11"),
            make_event(240, "192.0.2.10"),
        ]

        alerts = detect_ssh_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["source_ip"], "192.0.2.10")

    def test_failed_publickey_is_counted(self):
        events = [
            make_event(seconds, event_type="failed_publickey")
            for seconds in (0, 60, 120, 180, 240)
        ]

        self.assertEqual(len(detect_ssh_brute_force(events)), 1)

    def test_successful_events_are_not_counted(self):
        events = [
            make_event(seconds, event_type="accepted_password")
            for seconds in (0, 60, 120, 180, 240)
        ]

        self.assertEqual(detect_ssh_brute_force(events), [])

    def test_timezone_naive_timestamp_is_ignored(self):
        events = [make_event(seconds) for seconds in (0, 60, 120, 180)]
        events.append({
            "event_type": "failed_password",
            "source_ip": "192.0.2.10",
            "timestamp_utc": "2026-12-03T10:04:00",
        })

        self.assertEqual(detect_ssh_brute_force(events), [])

    def test_invalid_source_ip_is_ignored(self):
        events = [
            make_event(seconds, source_ip="not-an-ip")
            for seconds in (0, 60, 120, 180, 240)
        ]

        self.assertEqual(detect_ssh_brute_force(events), [])

    def test_invalid_rule_parameters_raise_value_error(self):
        with self.assertRaises(ValueError):
            detect_ssh_brute_force([], threshold=0)

        with self.assertRaises(ValueError):
            detect_ssh_brute_force([], window_seconds=0)

    def test_case001_evidence_does_not_trigger_alert(self):
        events = parse_file(
            "cases/CASE-001-linux-ssh/evidence/ssh-auth-events.txt"
        )

        alerts = detect_ssh_brute_force(events)

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()
