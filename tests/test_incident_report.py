import unittest
import os
import tempfile

from automation.incident_report.report_generator import generate_report


class TestIncidentReport(unittest.TestCase):

    def setUp(self):
        self.case_data = {
            "case_id": "CASE-TEST-001",
            "title": "Suspicious Login Activity",
            "severity": "Medium",
            "status": "Under investigation",
            "summary": "Multiple unusual login attempts were observed.",
            "affected_assets": ["WS-01", "SRV-01"],
            "timeline": ["2026-12-01 10:00 UTC - Login alert generated"],
            "evidence": ["E-001 - Authentication log"],
            "findings": ["Repeated login failures from one source"],
            "recommended_next_steps": ["Review authentication logs"],
            "analyst_assessment": "Further investigation is required.",
            "limitations": ["Source attribution has not been established"]
        }

    def test_generates_report(self):
        report = generate_report(self.case_data)
        self.assertIn("# Incident Report — CASE-TEST-001", report)

    def test_includes_case_overview(self):
        report = generate_report(self.case_data)
        self.assertIn("Suspicious Login Activity", report)
        self.assertIn("Medium", report)
        self.assertIn("Under investigation", report)

    def test_includes_investigation_sections(self):
        report = generate_report(self.case_data)
        self.assertIn("Affected Assets", report)
        self.assertIn("Timeline", report)
        self.assertIn("Evidence Collected", report)
        self.assertIn("Investigation Findings", report)
        self.assertIn("Recommended Next Steps", report)

    def test_includes_supplied_evidence(self):
        report = generate_report(self.case_data)
        self.assertIn("E-001 - Authentication log", report)

    def test_handles_missing_fields(self):
        report = generate_report({"case_id": "CASE-002"})
        self.assertIn("CASE-002", report)
        self.assertIn("Not provided", report)

    def test_handles_empty_lists(self):
        report = generate_report({
            "case_id": "CASE-003",
            "affected_assets": [],
            "evidence": []
        })
        self.assertIn("Affected Assets", report)
        self.assertIn("Evidence Collected", report)
        self.assertIn("- Not provided", report)

    def test_rejects_invalid_input(self):
        with self.assertRaises(ValueError):
            generate_report("invalid")

    def test_rejects_invalid_list_field(self):
        with self.assertRaises(ValueError):
            generate_report({
                "case_id": "CASE-004",
                "evidence": "not-a-list"
            })

    def test_rejects_non_string_list_items(self):
        with self.assertRaises(ValueError):
            generate_report({
                "case_id": "CASE-005",
                "evidence": ["Valid evidence", 123]
            })


    def test_exports_report(self):
        from automation.incident_report.report_generator import export_report

        report = generate_report(self.case_data)
        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = os.path.join(temp_dir, "incident-report.md")
            export_report(report, output_file)
            with open(output_file, encoding="utf-8") as file:
                saved_report = file.read()
        self.assertEqual(saved_report, report)

    def test_rejects_non_string_report_export(self):
        from automation.incident_report.report_generator import export_report
        with self.assertRaises(ValueError):
            export_report(None, "unused.md")


if __name__ == "__main__":
    unittest.main()
