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
