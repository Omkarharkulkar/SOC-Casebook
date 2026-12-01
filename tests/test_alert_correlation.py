import unittest

from automation.alert_correlation.correlate import correlate_alerts


class TestAlertCorrelation(unittest.TestCase):

    def setUp(self):
        self.alerts = [
            {"id": "A1", "host": "WS-01", "user": "alice",
             "timestamp": "2026-12-01T10:00:00Z"},
            {"id": "A2", "host": "ws-01", "user": "bob",
             "timestamp": "2026-12-01T10:15:00Z"},
            {"id": "A3", "host": "WS-02", "user": "alice",
             "timestamp": "2026-12-01T10:20:00Z"},
            {"id": "A4", "host": "WS-03", "user": "charlie",
             "timestamp": "2026-12-01T12:00:00Z"},
        ]

    def test_shared_host_correlates(self):
        result = correlate_alerts(self.alerts)
        self.assertEqual(result["correlated_groups"][0]["alert_count"], 3)

    def test_transitive_relationship(self):
        result = correlate_alerts(self.alerts)
        ids = {
            a["id"] for a in result["correlated_groups"][0]["alerts"]
        }
        self.assertEqual(ids, {"A1", "A2", "A3"})

    def test_unrelated_alert_remains_separate(self):
        result = correlate_alerts(self.alerts)
        self.assertEqual(len(result["uncorrelated_alerts"]), 1)
        self.assertEqual(result["uncorrelated_alerts"][0]["id"], "A4")

    def test_outside_time_window_not_correlated(self):
        alerts = [
            {"host": "WS-01", "timestamp": "2026-12-01T10:00:00Z"},
            {"host": "WS-01", "timestamp": "2026-12-01T11:00:00Z"},
        ]
        result = correlate_alerts(alerts)
        self.assertEqual(len(result["correlated_groups"]), 0)

    def test_missing_timestamp_not_correlated(self):
        alerts = [
            {"host": "WS-01"},
            {"host": "WS-01", "timestamp": "2026-12-01T10:00:00Z"},
        ]
        result = correlate_alerts(alerts)
        self.assertEqual(len(result["correlated_groups"]), 0)

    def test_case_insensitive_matching(self):
        alerts = [
            {"host": "WS-01", "timestamp": "2026-12-01T10:00:00Z"},
            {"host": "ws-01", "timestamp": "2026-12-01T10:05:00Z"},
        ]
        result = correlate_alerts(alerts)
        self.assertEqual(len(result["correlated_groups"]), 1)

    def test_invalid_window(self):
        with self.assertRaises(ValueError):
            correlate_alerts(self.alerts, -1)

    def test_invalid_alert(self):
        with self.assertRaises(ValueError):
            correlate_alerts([{"host": "WS-01"}, "invalid"])

    def test_empty_input(self):
        result = correlate_alerts([])
        self.assertEqual(result["total_alerts"], 0)


if __name__ == "__main__":
    unittest.main()
