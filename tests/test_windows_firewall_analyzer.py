import unittest
from automation.windows_firewall_analyzer.analyzer import analyze_firewall_events


class TestFirewallAnalyzer(unittest.TestCase):

    def setUp(self):
        self.event = {
            "event_id": 5156,
            "timestamp": "2026-12-01T10:00:00Z",
            "computer": "WORKSTATION-01",
            "event_data": {
                "RuleName": "TestRule",
                "Application": "example.exe",
                "Direction": "%%14593",
                "SourceAddress": "192.168.1.10",
                "SourcePort": "50000",
                "DestAddress": "192.168.1.20",
                "DestPort": "443",
                "Protocol": "6",
                "User": "CORP\\analyst",
            },
        }

    def test_permitted_connection(self):
        self.assertEqual(analyze_firewall_events([self.event])[0]["activity"], "Connection permitted")

    def test_blocked_connection(self):
        result = analyze_firewall_events([{"event_id": 5157}])
        self.assertEqual(result[0]["activity"], "Connection blocked")

    def test_rule_added(self):
        self.assertEqual(analyze_firewall_events([{"event_id": 4946}])[0]["activity"], "Firewall rule added")

    def test_rule_modified(self):
        self.assertEqual(analyze_firewall_events([{"event_id": 4947}])[0]["activity"], "Firewall rule modified")

    def test_rule_deleted(self):
        self.assertEqual(analyze_firewall_events([{"event_id": 4948}])[0]["activity"], "Firewall rule deleted")

    def test_extracts_rule_name(self):
        self.assertEqual(analyze_firewall_events([self.event])[0]["rule_name"], "TestRule")

    def test_extracts_application(self):
        self.assertEqual(analyze_firewall_events([self.event])[0]["application"], "example.exe")

    def test_extracts_addresses(self):
        result = analyze_firewall_events([self.event])[0]
        self.assertEqual(result["source_address"], "192.168.1.10")
        self.assertEqual(result["destination_address"], "192.168.1.20")

    def test_extracts_ports(self):
        result = analyze_firewall_events([self.event])[0]
        self.assertEqual(result["source_port"], "50000")
        self.assertEqual(result["destination_port"], "443")

    def test_extracts_protocol_and_direction(self):
        result = analyze_firewall_events([self.event])[0]
        self.assertEqual(result["protocol"], "6")
        self.assertEqual(result["direction"], "%%14593")

    def test_extracts_timestamp_and_host(self):
        result = analyze_firewall_events([self.event])[0]
        self.assertEqual(result["timestamp"], "2026-12-01T10:00:00Z")
        self.assertEqual(result["computer"], "WORKSTATION-01")

    def test_preserves_original(self):
        self.assertIs(analyze_firewall_events([self.event])[0]["original_event"], self.event)

    def test_requires_review(self):
        self.assertTrue(analyze_firewall_events([self.event])[0]["review_required"])

    def test_ignores_unrelated_events(self):
        self.assertEqual(analyze_firewall_events([{"event_id": 4624}]), [])

    def test_rejects_invalid_input(self):
        with self.assertRaises(ValueError):
            analyze_firewall_events("invalid")
        with self.assertRaises(ValueError):
            analyze_firewall_events(["invalid"])

    def test_handles_missing_event_data(self):
        result = analyze_firewall_events([{"event_id": 5156}])[0]
        self.assertIsNone(result["source_address"])
        self.assertIsNone(result["destination_port"])


if __name__ == "__main__":
    unittest.main()
