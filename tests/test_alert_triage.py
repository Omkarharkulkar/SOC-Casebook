import unittest

from automation.alert_triage.triage import triage_alert


class TestAlertTriage(unittest.TestCase):

    def test_high_severity(self):
        result = triage_alert({"title": "Suspicious login", "severity": "HIGH"})
        self.assertEqual(result["severity"], "high")

    def test_critical_severity(self):
        result = triage_alert({"severity": "critical"})
        self.assertEqual(result["severity"], "critical")

    def test_moderate_maps_to_medium(self):
        result = triage_alert({"severity": "moderate"})
        self.assertEqual(result["severity"], "medium")

    def test_unknown_severity_not_guessed(self):
        result = triage_alert({"title": "Unusual activity"})
        self.assertEqual(result["severity"], "unknown")

    def test_host_alias(self):
        result = triage_alert({"host": "WS-01"})
        self.assertEqual(result["hostname"], "WS-01")

    def test_alert_id_alias(self):
        result = triage_alert({"id": "ALT-001"})
        self.assertEqual(result["alert_id"], "ALT-001")

    def test_investigation_steps_present(self):
        result = triage_alert({"severity": "high"})
        self.assertGreater(len(result["investigation_steps"]), 0)

    def test_review_required(self):
        result = triage_alert({"severity": "low"})
        self.assertEqual(result["status"], "review_required")

    def test_invalid_alert_type(self):
        with self.assertRaises(ValueError):
            triage_alert("not an alert")

    def test_empty_alert(self):
        result = triage_alert({})
        self.assertEqual(result["title"], "Untitled alert")
        self.assertEqual(result["severity"], "unknown")


if __name__ == "__main__":
    unittest.main()
