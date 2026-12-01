import unittest
from automation.windows_firewall_analyzer.analyzer import analyze_firewall_events


class TestFirewallAnalyzer(unittest.TestCase):
    def setUp(self):
        self.event = {
            "event_id": 5156,
            "timestamp": "2026-12-01T10:00:00Z",
            "computer": "WS-01",
            "event_data": {
                "Application": "\\device\\harddiskvolume1\\app.exe",
                "Direction": "%%14593",
                "SourceAddress": "192.168.1.10",
                "SourcePort": "50000",
                "DestAddress": "203.0.113.10",
                "DestPort": "443",
                "Protocol": "6",
                "FilterRTID": "123",
                "LayerRTID": "456",
            },
        }

    def test_permitted_connection(self):
        self.assertEqual(analyze_firewall_events([self.event])[0]["activity"], "Connection permitted")

    def test_blocked_connection(self):
        result = analyze_firewall_events([{"event_id": 5157}])
        self.assertEqual(result[0]["activity"], "Connection blocked")

    def test_local_port_bind(self):
        result = analyze_firewall_events([{"event_id": 5158}])
        self.assertEqual(result[0]["activity"], "Local port bind")

    def test_extracts_application(self):
        self.assertIn("app.exe", analyze_firewall_events([self.event])[0]["application"])

    def test_extracts_direction(self):
        self.assertEqual(analyze_firewall_events([self.event])[0]["direction"], "%%14593")

    def test_extracts_addresses(self):
        result = analyze_firewall_events([self.event])[0]
        self.assertEqual(result["source_address"], "192.168.1.10")
        self.assertEqual(result["destination_address"], "203.0.113.10")

    def test_extracts_ports(self):
        result = analyze_firewall_events([self.event])[0]
        self.assertEqual(result["source_port"], "50000")
        self.assertEqual(result["destination_port"], "443")

    def test_extracts_protocol_and_ids(self):
        result = analyze_firewall_events([self.event])[0]
        self.assertEqual(result["protocol"], "6")
        self.assertEqual(result["filter_id"], "123")
        self.assertEqual(result["layer_id"], "456")

    def test_extracts_event_context(self):
        result = analyze_firewall_events([self.event])[0]
        self.assertEqual(result["computer"], "WS-01")
        self.assertEqual(result["timestamp"], "2026-12-01T10:00:00Z")

    def test_preserves_original(self):
        self.assertIs(analyze_firewall_events([self.event])[0]["original_event"], self.event)

    def test_requires_review(self):
        self.assertTrue(analyze_firewall_events([self.event])[0]["review_required"])

    def test_ignores_unrelated_events(self):
        self.assertEqual(analyze_firewall_events([{"event_id": 4624}]), [])

    def test_handles_missing_data(self):
        result = analyze_firewall_events([{"event_id": 5156}])[0]
        self.assertIsNone(result["application"])
        self.assertIsNone(result["source_address"])

    def test_rejects_non_list(self):
        with self.assertRaises(ValueError):
            analyze_firewall_events({})

    def test_rejects_invalid_event(self):
        with self.assertRaises(ValueError):
            analyze_firewall_events(["invalid"])


if __name__ == "__main__":
    unittest.main()
