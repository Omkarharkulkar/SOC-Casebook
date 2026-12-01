import unittest
from automation.windows_network_profile_analyzer.analyzer import analyze_network_events


class TestNetworkAnalyzer(unittest.TestCase):
    def setUp(self):
        self.event = {
            "event_id": 10000,
            "timestamp": "2026-12-01T10:00:00Z",
            "computer": "HOST-01",
            "event_data": {
                "Name": "Office Network",
                "Guid": "profile-guid",
                "Category": "2",
                "InterfaceName": "Ethernet",
                "InterfaceGuid": "interface-guid",
                "User": "analyst",
            },
        }

    def test_connected(self):
        self.assertEqual(analyze_network_events([self.event])[0]["activity"], "Network connected")

    def test_disconnected(self):
        self.assertEqual(analyze_network_events([{"event_id": 10001}])[0]["activity"], "Network disconnected")

    def test_connection_failed(self):
        self.assertEqual(analyze_network_events([{"event_id": 10002}])[0]["activity"], "Network connection failed")

    def test_profile_changed(self):
        self.assertEqual(analyze_network_events([{"event_id": 4004}])[0]["activity"], "Network profile changed")

    def test_profile_name(self):
        self.assertEqual(analyze_network_events([self.event])[0]["profile_name"], "Office Network")

    def test_profile_guid(self):
        self.assertEqual(analyze_network_events([self.event])[0]["profile_guid"], "profile-guid")

    def test_category(self):
        self.assertEqual(analyze_network_events([self.event])[0]["category"], "2")

    def test_interface(self):
        result = analyze_network_events([self.event])[0]
        self.assertEqual(result["interface_name"], "Ethernet")
        self.assertEqual(result["interface_guid"], "interface-guid")

    def test_user(self):
        self.assertEqual(analyze_network_events([self.event])[0]["user"], "analyst")

    def test_host_timestamp(self):
        result = analyze_network_events([self.event])[0]
        self.assertEqual(result["computer"], "HOST-01")
        self.assertEqual(result["timestamp"], "2026-12-01T10:00:00Z")

    def test_preserves_original(self):
        self.assertIs(analyze_network_events([self.event])[0]["original_event"], self.event)

    def test_ignores_unrelated(self):
        self.assertEqual(analyze_network_events([{"event_id": 4624}]), [])

    def test_missing_fields(self):
        self.assertIsNone(analyze_network_events([{"event_id": 10000}])[0]["profile_name"])

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            analyze_network_events("invalid")
        with self.assertRaises(ValueError):
            analyze_network_events([None])


if __name__ == "__main__":
    unittest.main()
