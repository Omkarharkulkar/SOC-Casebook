import unittest

from automation.windows_logon_analyzer.analyzer import (
    analyze_logon_events,
    normalize_ip,
)


class TestWindowsLogonAnalyzer(unittest.TestCase):

    def make_event(self, event_id=4624, event_data=None):
        return {
            "event_id": event_id,
            "timestamp": "2026-12-01T10:00:00Z",
            "computer": "WS-01",
            "event_data": event_data or {
                "TargetUserName": "alice",
                "LogonType": "10",
                "IpAddress": "192.168.1.20",
                "WorkstationName": "CLIENT-01",
                "AuthenticationPackageName": "Negotiate",
            },
        }

    def test_successful_logon(self):
        result = analyze_logon_events([self.make_event()])
        self.assertEqual(result[0]["type"], "successful_logon")

    def test_failed_logon(self):
        result = analyze_logon_events([
            self.make_event(4625)
        ])
        self.assertEqual(result[0]["type"], "failed_logon")

    def test_remote_interactive_logon(self):
        result = analyze_logon_events([self.make_event()])
        self.assertEqual(result[0]["logon_type_name"], "RemoteInteractive")

    def test_network_logon(self):
        event = self.make_event(
            event_data={"LogonType": "3"}
        )
        result = analyze_logon_events([event])
        self.assertEqual(result[0]["logon_type_name"], "Network")

    def test_unknown_logon_type(self):
        event = self.make_event(
            event_data={"LogonType": "99"}
        )
        result = analyze_logon_events([event])
        self.assertEqual(result[0]["logon_type_name"], "Unknown")

    def test_source_ip_extracted(self):
        result = analyze_logon_events([self.make_event()])
        self.assertEqual(result[0]["source_ip"], "192.168.1.20")

    def test_invalid_source_ip(self):
        event = self.make_event(
            event_data={"IpAddress": "invalid"}
        )
        result = analyze_logon_events([event])
        self.assertIsNone(result[0]["source_ip"])

    def test_ipv6_address(self):
        self.assertEqual(
            normalize_ip("2001:db8::1"), "2001:db8::1"
        )

    def test_workstation_extracted(self):
        result = analyze_logon_events([self.make_event()])
        self.assertEqual(result[0]["source_workstation"], "CLIENT-01")

    def test_authentication_package_extracted(self):
        result = analyze_logon_events([self.make_event()])
        self.assertEqual(
            result[0]["authentication_package"], "Negotiate"
        )

    def test_failure_status_extracted(self):
        event = self.make_event(
            4625,
            {"Status": "0xC000006D", "SubStatus": "0xC000006A"},
        )
        result = analyze_logon_events([event])
        self.assertEqual(result[0]["failure_status"], "0xC000006D")
        self.assertEqual(
            result[0]["failure_substatus"], "0xC000006A"
        )

    def test_unrelated_event_ignored(self):
        self.assertEqual(
            analyze_logon_events([self.make_event(4740)]), []
        )

    def test_original_event_preserved(self):
        event = self.make_event()
        result = analyze_logon_events([event])
        self.assertEqual(result[0]["original_event"], event)

    def test_invalid_input_list(self):
        with self.assertRaises(ValueError):
            analyze_logon_events("invalid")

    def test_invalid_event_record(self):
        with self.assertRaises(ValueError):
            analyze_logon_events(["invalid"])

    def test_empty_events(self):
        self.assertEqual(analyze_logon_events([]), [])


if __name__ == "__main__":
    unittest.main()
