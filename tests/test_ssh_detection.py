import unittest
from datetime import datetime, timedelta, timezone

from minisoc.detection.ssh_bruteforce import detect_brute_force


BASE_TIME = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)


def make_event(seconds, source_ip="192.0.2.10",
               event_type="failed_password"):
    timestamp = BASE_TIME + timedelta(seconds=seconds)
    return {
        "event_type": event_type,
        "source_ip": source_ip,
        "timestamp_utc": timestamp.isoformat(),
    }


class TestSSHBruteForceDetection(unittest.TestCase):

    def test_five_failures_within_five_minutes_alert(self):
        events = [make_event(i * 30) for i in range(5)]
        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["source_ip"], "192.0.2.10")
        self.assertEqual(alerts[0]["failure_count"], 5)

    def test_four_failures_do_not_alert(self):
        events = [make_event(i * 30) for i in range(4)]
        self.assertEqual(detect_brute_force(events), [])

    def test_failures_outside_five_minute_window_do_not_alert(self):
        events = [make_event(i * 100) for i in range(5)]
        self.assertEqual(detect_brute_force(events), [])

    def test_source_ips_are_evaluated_separately(self):
        events = [
            make_event(0, "192.0.2.10"),
            make_event(30, "192.0.2.20"),
            make_event(60, "192.0.2.10"),
            make_event(90, "192.0.2.20"),
            make_event(120, "192.0.2.10"),
            make_event(150, "192.0.2.20"),
            make_event(180, "192.0.2.10"),
            make_event(210, "192.0.2.20"),
        ]

        alerts = detect_brute_force(events)
        self.assertEqual(alerts, [])

    def test_successful_logins_are_not_counted(self):
        events = [
            make_event(i * 30, event_type="accepted_password")
            for i in range(6)
        ]
        self.assertEqual(detect_brute_force(events), [])

    def test_failed_password_and_publickey_are_counted(self):
        events = [
            make_event(0, event_type="failed_password"),
            make_event(30, event_type="failed_publickey"),
            make_event(60, event_type="failed_password"),
            make_event(90, event_type="failed_publickey"),
            make_event(120, event_type="failed_password"),
        ]

        self.assertEqual(len(detect_brute_force(events)), 1)

    def test_invalid_or_timezone_naive_timestamps_are_ignored(self):
        events = [
            make_event(0),
            make_event(30),
            make_event(60),
            make_event(90),
            {
                "event_type": "failed_password",
                "source_ip": "192.0.2.10",
                "timestamp_utc": "not-a-timestamp",
            },
            {
                "event_type": "failed_password",
                "source_ip": "192.0.2.10",
                "timestamp_utc": "2026-12-03T10:02:00",
            },
        ]

        self.assertEqual(detect_brute_force(events), [])

    def test_invalid_threshold_is_rejected(self):
        with self.assertRaises(ValueError):
            detect_brute_force([], threshold=0)


if __name__ == "__main__":
    unittest.main()
