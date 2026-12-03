import unittest
from automation.ioc_enrichment.ioc_enricher import normalize_ioc, enrich


class TestIOCEnrichment(unittest.TestCase):

    def test_ipv4(self):
        self.assertEqual(normalize_ioc("8.8.8.8"), ("ip", "8.8.8.8"))

    def test_ipv6(self):
        self.assertEqual(normalize_ioc("2001:4860:4860::8888")[0], "ip")

    def test_domain(self):
        self.assertEqual(normalize_ioc("Example.COM."), ("domain", "example.com"))

    def test_url(self):
        self.assertEqual(
            normalize_ioc("HTTPS://Example.com/path"),
            ("url", "https://example.com/path")
        )

    def test_defanged_domain(self):
        self.assertEqual(
            normalize_ioc("example[.]com"),
            ("domain", "example.com"),
        )

    def test_defanged_https_url(self):
        self.assertEqual(
            normalize_ioc("hxxps://example[.]com/login"),
            ("url", "https://example.com/login"),
        )

    def test_defanged_http_scheme_is_case_insensitive(self):
        self.assertEqual(
            normalize_ioc("HXXP://example.com/path"),
            ("url", "http://example.com/path"),
        )

    def test_original_defanged_input_is_preserved(self):
        original = "hxxps://example[.]com/path"
        result = enrich(original)
        self.assertEqual(result["input"], original)
        self.assertEqual(result["ioc"], "https://example.com/path")

    def test_malformed_url_is_invalid(self):
        self.assertEqual(enrich("http://[")["status"], "invalid")

    def test_hash_types(self):
        for length, expected in [(32, "md5"), (40, "sha1"), (64, "sha256")]:
            self.assertEqual(normalize_ioc("A" * length)[0], expected)

    def test_invalid_domain(self):
        with self.assertRaises(ValueError):
            normalize_ioc("bad domain")

    def test_single_label_domain(self):
        with self.assertRaises(ValueError):
            normalize_ioc("localhost")

    def test_url_credentials_rejected(self):
        with self.assertRaises(ValueError):
            normalize_ioc("https://user:pass@example.com")

    def test_non_http_scheme_rejected(self):
        with self.assertRaises(ValueError):
            normalize_ioc("ftp://example.com")

    def test_invalid_ioc(self):
        self.assertEqual(enrich("not a valid IOC")["status"], "invalid")

    def test_no_provider_is_unknown(self):
        result = enrich("8.8.8.8")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["verdict"], "unknown")


if __name__ == "__main__":
    unittest.main()


class TestVirusTotalReliability(unittest.TestCase):
    def make_response(self):
        import json
        from unittest.mock import MagicMock

        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = json.dumps({
            "data": {"attributes": {
                "last_analysis_stats": {"malicious": 0, "suspicious": 0}
            }}
        }).encode()
        return response

    def test_duplicate_lookup_uses_cache(self):
        from unittest.mock import patch
        from automation.ioc_enrichment.ioc_enricher import VirusTotal

        provider = VirusTotal("test-key", cache_path=f"/tmp/soc-casebook-test-{id(self)}.json")
        with patch("urllib.request.urlopen", return_value=self.make_response()) as request:
            provider.lookup("ip", "8.8.8.8")
            provider.lookup("ip", "8.8.8.8")
        self.assertEqual(request.call_count, 1)

    def test_rate_limit_is_retried(self):
        from email.message import Message
        from urllib.error import HTTPError
        from unittest.mock import patch
        from automation.ioc_enrichment.ioc_enricher import VirusTotal

        headers = Message()
        headers["Retry-After"] = "0"
        error = HTTPError("https://example.test", 429, "Rate limited", headers, None)
        provider = VirusTotal("test-key", cache_path=f"/tmp/soc-casebook-test-{id(self)}.json")

        with patch("urllib.request.urlopen",
                   side_effect=[error, self.make_response()]) as request, \
             patch("automation.ioc_enrichment.ioc_enricher.time.sleep"):
            result = provider.lookup("ip", "8.8.8.8")

        self.assertEqual(request.call_count, 2)
        self.assertEqual(result["verdict"], "no_detections")


class TestIOCRefangingExtensions(unittest.TestCase):

    def test_parenthesized_defanged_domain(self):
        self.assertEqual(normalize_ioc("example(.)com"),
                         ("domain", "example.com"))

    def test_dot_word_defanged_domain(self):
        self.assertEqual(normalize_ioc("example[dot]com"),
                         ("domain", "example.com"))

    def test_defanged_url_colon(self):
        self.assertEqual(
            normalize_ioc("hxxps[:]//example[dot]com/path"),
            ("url", "https://example.com/path")
        )

    def test_dot_word_defanging_is_case_insensitive(self):
        self.assertEqual(
            normalize_ioc("example[DOT]com"),
            ("domain", "example.com"),
        )

    def test_https_scheme_defanging_is_case_insensitive(self):
        self.assertEqual(
            normalize_ioc("HXXPS://example.com/path"),
            ("url", "https://example.com/path"),
        )


class TestVirusTotalPersistentCache(unittest.TestCase):

    def make_response(self):
        import json
        from unittest.mock import MagicMock

        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = json.dumps({
            "data": {"attributes": {
                "last_analysis_stats": {"malicious": 0, "suspicious": 0}
            }}
        }).encode()
        return response

    def test_cache_survives_new_provider_instance(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from automation.ioc_enrichment.ioc_enricher import VirusTotal

        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory) / "cache.json"
            first = VirusTotal("test-key", cache_path=str(cache))
            with patch("urllib.request.urlopen",
                       return_value=self.make_response()) as request:
                first.lookup("ip", "8.8.8.8")
                self.assertEqual(request.call_count, 1)

            second = VirusTotal("test-key", cache_path=str(cache))
            with patch("urllib.request.urlopen") as request:
                result = second.lookup("ip", "8.8.8.8")
                request.assert_not_called()

            self.assertEqual(result["verdict"], "no_detections")

    def test_expired_cache_entry_is_not_reused(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from automation.ioc_enrichment.ioc_enricher import VirusTotal

        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory) / "cache.json"
            first = VirusTotal("test-key", cache_path=str(cache))
            with patch("urllib.request.urlopen",
                       return_value=self.make_response()):
                first.lookup("ip", "8.8.8.8")

            second = VirusTotal(
                "test-key", cache_path=str(cache), cache_ttl=0
            )
            with patch("urllib.request.urlopen",
                       return_value=self.make_response()) as request:
                second.lookup("ip", "8.8.8.8")
                self.assertEqual(request.call_count, 1)

    def test_invalid_cache_file_is_ignored(self):
        import tempfile
        from pathlib import Path
        from automation.ioc_enrichment.ioc_enricher import VirusTotal

        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory) / "cache.json"
            cache.write_text("not valid JSON", encoding="utf-8")
            provider = VirusTotal("test-key", cache_path=str(cache))
            self.assertEqual(provider.cache, {})
