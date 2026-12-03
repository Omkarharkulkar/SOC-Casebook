import unittest

from automation.windows_process_analyzer.analyzer import (
    analyze_process_events,
    load_process_events_csv,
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


    def test_service_parent_cmd_execution_detected(self):
        event = self.make_event(
            process=r"C:\Windows\System32\cmd.exe",
            command=r'cmd.exe /Q /c whoami > C:\Windows\Temp\svc.out 2>&1',
            parent=r"C:\Windows\System32\services.exe",
        )
        findings = analyze_process_events([event])
        names = [item["name"] for item in findings[0]["indicators"]]

        self.assertIn("service_parent_cmd_execution", names)
        self.assertIn("whoami", names)

    def test_service_parent_without_cmd_child_not_detected(self):
        event = self.make_event(
            process=r"C:\Windows\System32\notepad.exe",
            command="notepad.exe",
            parent=r"C:\Windows\System32\services.exe",
        )
        self.assertEqual(analyze_process_events([event]), [])

    def test_csv_loader_maps_case003_columns(self):
        import os
        import tempfile
        from automation.windows_process_analyzer.analyzer import (
            load_process_events_csv,
        )

        content = (
            "timestamp,event_id,process,parent_process,command_line,"
            "account_ref\n"
            '2026-11-16 11:22:05,4688,cmd.exe,services.exe,'
            '"cmd.exe /Q /c whoami",HOST-ACCOUNT-01\n'
        )

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".csv", encoding="utf-8",
            delete=False
        ) as handle:
            handle.write(content)
            path = handle.name

        try:
            events = load_process_events_csv(path)
            findings = analyze_process_events(events)
            self.assertEqual(len(events), 1)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["user"], "HOST-ACCOUNT-01")
        finally:
            os.unlink(path)


    def test_sysmon_timeline_csv_loader(self):
        import os
        import tempfile

        content = (
            "Timestamp,EventID,Computer,Details\n"
            '"2026-11-15 22:50:31.183 +05:30",1,IEWIN7,'
            '"Cmdline: python winpwnage.py -u execute ¦ '
            'Proc: C:\\Python27\\python.exe ¦ '
            'User: IEWIN7\\IEUser ¦ '
            'ParentCmdline: C:\\Windows\\System32\\cmd.exe"\n'
        )

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".csv", encoding="utf-8",
            delete=False
        ) as handle:
            handle.write(content)
            path = handle.name

        try:
            events = load_process_events_csv(path)
            self.assertEqual(events[0]["event_id"], 1)
            self.assertEqual(
                events[0]["event_data"]["CommandLine"],
                "python winpwnage.py -u execute",
            )
            self.assertEqual(
                events[0]["event_data"]["ParentProcessName"],
                r"C:\Windows\System32\cmd.exe",
            )
            self.assertEqual(analyze_process_events(events), [])
        finally:
            os.unlink(path)

    def test_case002_4688_csv_loader(self):
        import os
        import tempfile

        content = (
            "Timestamp,EventID,RecordID,ProcessName,ParentProcess,"
            "NewProcessID,CreatorProcessID\n"
            "2026-11-13 11:34:26,4688,1934540,"
            "WmiPrvSE.exe,svchost.exe,0x2860,0x504\n"
        )

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".csv", encoding="utf-8",
            delete=False
        ) as handle:
            handle.write(content)
            path = handle.name

        try:
            events = load_process_events_csv(path)
            self.assertEqual(events[0]["event_id"], 4688)
            self.assertEqual(
                events[0]["event_data"]["ProcessName"], "WmiPrvSE.exe"
            )
            self.assertEqual(
                events[0]["event_data"]["ParentProcessName"], "svchost.exe"
            )
            self.assertEqual(events[0]["event_data"]["CommandLine"], "")
        finally:
            os.unlink(path)

    def test_service_parent_finding_preserves_full_command_line(self):
        command = (
            r'cmd.exe /Q /c whoami > C:\Windows\Temp\svc.out 2>&1'
        )
        event = self.make_event(
            process=r"C:\Windows\System32\cmd.exe",
            command=command,
            parent=r"C:\Windows\System32\services.exe",
        )
        finding = analyze_process_events([event])[0]
        self.assertEqual(finding["command_line"], command)


if __name__ == "__main__":
    unittest.main()
