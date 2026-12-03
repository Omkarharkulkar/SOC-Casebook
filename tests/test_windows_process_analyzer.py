import unittest

from automation.windows_process_analyzer.analyzer import (
    analyze_process_events,
)


class TestWindowsProcessAnalyzer(unittest.TestCase):

    def make_event(
        self,
        event_id=4688,
        process="C:\\Windows\\System32\\notepad.exe",
        command="notepad.exe",
        parent="explorer.exe",
    ):
        return {
            "event_id": event_id,
            "timestamp": "2026-12-01T10:00:00Z",
            "computer": "WS-01",
            "event_data": {
                "NewProcessName": process,
                "CommandLine": command,
                "ParentProcessName": parent,
                "SubjectUserName": "alice",
            },
        }

    def test_powershell_detected(self):
        event = self.make_event(
            process="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            command="powershell.exe",
        )
        findings = analyze_process_events([event])
        self.assertEqual(len(findings), 1)

    def test_wscript_detected(self):
        event = self.make_event(command="wscript.exe")
        self.assertEqual(len(analyze_process_events([event])), 1)

    def test_cscript_detected(self):
        event = self.make_event(command="cscript.exe")
        self.assertEqual(len(analyze_process_events([event])), 1)

    def test_mshta_detected(self):
        event = self.make_event(command="mshta.exe")
        self.assertEqual(len(analyze_process_events([event])), 1)

    def test_rundll32_detected(self):
        event = self.make_event(command="rundll32.exe")
        self.assertEqual(len(analyze_process_events([event])), 1)

    def test_regsvr32_detected(self):
        event = self.make_event(command="regsvr32.exe")
        self.assertEqual(len(analyze_process_events([event])), 1)

    def test_pwsh_detected(self):
        event = self.make_event(command="pwsh.exe")
        self.assertEqual(len(analyze_process_events([event])), 1)

    def test_normal_process_ignored(self):
        event = self.make_event()
        self.assertEqual(analyze_process_events([event]), [])

    def test_unrelated_event_ignored(self):
        event = self.make_event(event_id=4624)
        self.assertEqual(analyze_process_events([event]), [])

    def test_case_insensitive_detection(self):
        event = self.make_event(command="POWERSHELL.EXE")
        self.assertEqual(len(analyze_process_events([event])), 1)

    def test_preserves_original_event(self):
        event = self.make_event(command="powershell.exe")
        findings = analyze_process_events([event])
        self.assertEqual(findings[0]["original_event"], event)

    def test_includes_process_context(self):
        event = self.make_event(command="powershell.exe")
        finding = analyze_process_events([event])[0]

        self.assertEqual(finding["user"], "alice")
        self.assertEqual(finding["computer"], "WS-01")
        self.assertEqual(finding["parent_process"], "explorer.exe")

    def test_ftp_parent_cmd_child_detected(self):
        event = self.make_event(
            process=r"C:\Windows\System32\cmd.exe",
            command="cmd.exe",
            parent=r"C:\Windows\System32\ftp.exe",
        )
        findings = analyze_process_events([event])
        self.assertEqual(len(findings), 1)
        self.assertIn(
            "ftp_parent_cmd_child",
            [item["name"] for item in findings[0]["indicators"]],
        )

    def test_ftp_parent_other_child_not_detected_by_pair_rule(self):
        event = self.make_event(
            process=r"C:\Windows\System32\notepad.exe",
            command="notepad.exe",
            parent="ftp.exe",
        )
        self.assertEqual(analyze_process_events([event]), [])

    def test_other_parent_cmd_child_not_detected_by_pair_rule(self):
        event = self.make_event(
            process=r"C:\Windows\System32\cmd.exe",
            command="cmd.exe",
            parent="explorer.exe",
        )
        self.assertEqual(analyze_process_events([event]), [])

    def test_discovery_commands_detected(self):
        for command in ("whoami.exe /all", "auditpol.exe /get",
                        "systeminfo.exe"):
            with self.subTest(command=command):
                event = self.make_event(command=command)
                self.assertEqual(len(analyze_process_events([event])), 1)

    def test_discovery_command_finding_remains_review_only(self):
        event = self.make_event(command="whoami.exe /all")
        finding = analyze_process_events([event])[0]
        self.assertEqual(finding["severity"], "medium")
        self.assertIn(
            "does not establish malicious activity",
            finding["analyst_note"],
        )

    def test_invalid_input_list(self):
        with self.assertRaises(ValueError):
            analyze_process_events("invalid")

    def test_invalid_event_record(self):
        with self.assertRaises(ValueError):
            analyze_process_events(["invalid"])

    def test_empty_events(self):
        self.assertEqual(analyze_process_events([]), [])


if __name__ == "__main__":
    unittest.main()
