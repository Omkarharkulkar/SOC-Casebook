import unittest
from automation.windows_dns_analyzer.analyzer import analyze_dns_events


class TestDNSAnalyzer(unittest.TestCase):
    def setUp(self):
        self.event = {
            "event_id": 3008,
            "timestamp": "2026-12-01T10:00:00Z",
            "computer": "HOST-01",
            "event_data": {
                "QueryName": "example.com",
                "QueryType": "A",
                "QueryOptions": "0",
                "Status": "0",
                "Results": "192.0.2.10",
                "User": "analyst",
            },
        }

    def test_query_event(self):
        self.assertEqual(analyze_dns_events([{"event_id": 3006}])[0]["activity"], "DNS query")

    def test_completed_event(self):
        self.assertEqual(analyze_dns_events([self.event])[0]["activity"], "DNS query completed")

    def test_query_name(self):
        self.assertEqual(analyze_dns_events([self.event])[0]["query_name"], "example.com")

    def test_query_type(self):
        self.assertEqual(analyze_dns_events([self.event])[0]["query_type"], "A")

    def test_status(self):
        self.assertEqual(analyze_dns_events([self.event])[0]["status"], "0")

    def test_results(self):
        self.assertEqual(analyze_dns_events([self.event])[0]["results"], "192.0.2.10")

    def test_user(self):
        self.assertEqual(analyze_dns_events([self.event])[0]["user"], "analyst")

    def test_computer(self):
        self.assertEqual(analyze_dns_events([self.event])[0]["computer"], "HOST-01")

    def test_timestamp(self):
        self.assertEqual(analyze_dns_events([self.event])[0]["timestamp"], "2026-12-01T10:00:00Z")

    def test_preserves_original(self):
        self.assertIs(analyze_dns_events([self.event])[0]["original_event"], self.event)

    def test_review_required(self):
        self.assertTrue(analyze_dns_events([self.event])[0]["review_required"])

    def test_ignores_unrelated_event(self):
        self.assertEqual(analyze_dns_events([{"event_id": 4624}]), [])

    def test_missing_fields(self):
        result = analyze_dns_events([{"event_id": 3006}])[0]
        self.assertIsNone(result["query_name"])
        self.assertIsNone(result["results"])

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            analyze_dns_events("invalid")
        with self.assertRaises(ValueError):
            analyze_dns_events([None])


if __name__ == "__main__":
    unittest.main()
