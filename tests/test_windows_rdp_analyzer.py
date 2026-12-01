import unittest
from automation.windows_rdp_analyzer.analyzer import analyze_rdp_events


class TestRDPAnalyzer(unittest.TestCase):
    def setUp(self):
        self.event = {
            "event_id": 4624,
            "timestamp": "2026-12-01T10:00:00Z",
            "computer": "HOST-01",
            "event_data": {
                "LogonType": "10",
                "TargetUserName": "analyst",
                "TargetDomainName": "CORP",
                "IpAddress": "192.168.1.20",
                "IpPort": "50123",
            },
        }

    def test_successful_rdp(self):
        self.assertEqual(analyze_rdp_events([self.event])[0]["activity"], "Successful logon")

    def test_failed_rdp(self):
        event = dict(self.event, event_id=4625)
        self.assertEqual(analyze_rdp_events([event])[0]["activity"], "Failed logon")

    def test_reconnected(self):
        result = analyze_rdp_events([{"event_id": 4778}])
        self.assertEqual(result[0]["activity"], "RDP session reconnected")

    def test_disconnected(self):
        result = analyze_rdp_events([{"event_id": 4779}])
        self.assertEqual(result[0]["activity"], "RDP session disconnected")

    def test_ignores_non_rdp_logon(self):
        event = dict(self.event, event_data={"LogonType": "3"})
        self.assertEqual(analyze_rdp_events([event]), [])

    def test_extracts_user(self):
        self.assertEqual(analyze_rdp_events([self.event])[0]["user"], "analyst")

    def test_extracts_domain(self):
        self.assertEqual(analyze_rdp_events([self.event])[0]["domain"], "CORP")

    def test_extracts_source(self):
        result = analyze_rdp_events([self.event])[0]
        self.assertEqual(result["source_address"], "192.168.1.20")
        self.assertEqual(result["source_port"], "50123")

    def test_extracts_host_and_timestamp(self):
        result = analyze_rdp_events([self.event])[0]
        self.assertEqual(result["computer"], "HOST-01")
        self.assertEqual(result["timestamp"], "2026-12-01T10:00:00Z")

    def test_preserves_original(self):
        self.assertIs(analyze_rdp_events([self.event])[0]["original_event"], self.event)

    def test_review_flag(self):
        self.assertTrue(analyze_rdp_events([self.event])[0]["review_required"])

    def test_ignores_unrelated_event(self):
        self.assertEqual(analyze_rdp_events([{"event_id": 1102}]), [])

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            analyze_rdp_events("invalid")
        with self.assertRaises(ValueError):
            analyze_rdp_events([None])

    def test_missing_fields(self):
        result = analyze_rdp_events([{"event_id": 4778}])[0]
        self.assertIsNone(result["user"])
        self.assertIsNone(result["source_address"])


if __name__ == "__main__":
    unittest.main()
