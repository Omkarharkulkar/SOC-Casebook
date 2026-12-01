import unittest
from unittest.mock import patch

from automation.windows_event_reference.reference import (
    lookup_event,
    search_events,
    main
)


class TestWindowsEventReference(unittest.TestCase):

    def test_lookup_successful_logon(self):
        result = lookup_event(4624)
        self.assertEqual(result["name"], "Successful Logon")

    def test_lookup_failed_logon(self):
        result = lookup_event(4625)
        self.assertEqual(result["name"], "Failed Logon")

    def test_lookup_unknown_event(self):
        self.assertIsNone(lookup_event(9999))

    def test_lookup_rejects_invalid_input(self):
        with self.assertRaises(ValueError):
            lookup_event("4624")

    def test_search_by_name(self):
        results = search_events("logon")
        self.assertIn(4624, results)
        self.assertIn(4625, results)

    def test_search_by_description(self):
        results = search_events("audit log")
        self.assertIn(1102, results)

    def test_search_case_insensitive(self):
        results = search_events("PROCESS")
        self.assertIn(4688, results)

    def test_search_no_results(self):
        self.assertEqual(search_events("unknown-term"), {})

    def test_search_rejects_empty_keyword(self):
        with self.assertRaises(ValueError):
            search_events(" ")

    def test_search_rejects_non_string(self):
        with self.assertRaises(ValueError):
            search_events(123)

    def test_cli_lookup(self):
        with patch("builtins.print"):
            self.assertEqual(main(["4624"]), 0)

    def test_cli_unknown_event(self):
        with patch("builtins.print"):
            self.assertEqual(main(["9999"]), 1)

    def test_cli_search(self):
        with patch("builtins.print"):
            self.assertEqual(main(["--search", "logon"]), 0)

    def test_cli_search_no_results(self):
        with patch("builtins.print"):
            self.assertEqual(main(["--search", "unknown-term"]), 1)


if __name__ == "__main__":
    unittest.main()
