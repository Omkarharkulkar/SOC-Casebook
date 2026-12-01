import unittest
from automation.windows_defender_analyzer.analyzer import analyze_defender_events


class TestDefenderAnalyzer(unittest.TestCase):

    def setUp(self):
        self.event = {
            "event_id": 1116,
            "timestamp": "2026-12-01T10:30:00Z",
            "computer": "WORKSTATION-01",
            "event_data": {
                "ThreatName": "Example.Threat",
                "SeverityName": "High",
                "Path": "C:\\Temp\\sample.exe",
                "DetectionSourceTypeID": "Antivirus",
                "ActionName": "Quarantine",
                "User": "CORP\\analyst",
            },
        }

    def test_detects_threat_event(self):
        self.assertEqual(analyze_defender_events([self.event])[0]["event_id"], 1116)

    def test_detects_action_event(self):
        self.assertEqual(analyze_defender_events([{"event_id": 1117}])[0]["activity"], "Threat action taken")

    def test_detects_configuration_event(self):
        self.assertEqual(analyze_defender_events([{"event_id": 5007}])[0]["activity"], "Defender configuration changed")

    def test_extracts_threat_name(self):
        self.assertEqual(analyze_defender_events([self.event])[0]["threat_name"], "Example.Threat")

    def test_extracts_severity(self):
        self.assertEqual(analyze_defender_events([self.event])[0]["severity"], "High")

    def test_extracts_resource(self):
        self.assertEqual(analyze_defender_events([self.event])[0]["resource"], "C:\\Temp\\sample.exe")

    def test_extracts_action_and_source(self):
        result = analyze_defender_events([self.event])[0]
        self.assertEqual(result["action"], "Quarantine")
        self.assertEqual(result["detection_source"], "Antivirus")

    def test_extracts_user_and_host(self):
        result = analyze_defender_events([self.event])[0]
        self.assertEqual(result["user"], "CORP\\analyst")
        self.assertEqual(result["computer"], "WORKSTATION-01")

    def test_extracts_timestamp(self):
        self.assertEqual(analyze_defender_events([self.event])[0]["timestamp"], "2026-12-01T10:30:00Z")

    def test_preserves_original_event(self):
        self.assertIs(analyze_defender_events([self.event])[0]["original_event"], self.event)

    def test_requires_review(self):
        self.assertTrue(analyze_defender_events([self.event])[0]["review_required"])

    def test_ignores_unrelated_event(self):
        self.assertEqual(analyze_defender_events([{"event_id": 4624}]), [])

    def test_handles_missing_fields(self):
        result = analyze_defender_events([{"event_id": 1116}])[0]
        self.assertIsNone(result["threat_name"])
        self.assertIsNone(result["resource"])

    def test_rejects_non_list(self):
        with self.assertRaises(ValueError):
            analyze_defender_events(self.event)

    def test_rejects_invalid_event(self):
        with self.assertRaises(ValueError):
            analyze_defender_events(["invalid"])


if __name__ == "__main__":
    unittest.main()
