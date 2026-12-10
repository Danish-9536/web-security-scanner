import os
import unittest
from unittest.mock import patch

from site_audit.audit import AuditError, _cookie_review, _evaluate, audit_site, normalize_target


class InputTests(unittest.TestCase):
    def test_adds_https_and_path(self):
        self.assertEqual(normalize_target("example.com"), "https://example.com/")

    def test_rejects_invalid_input(self):
        for value in ("", "ftp://example.com", "https://user:secret@example.com", "https://example.com:99999"):
            with self.subTest(value=value), self.assertRaises(AuditError):
                normalize_target(value)


class AssessmentTests(unittest.TestCase):
    def test_cookie_flags(self):
        cookies = _cookie_review(["session=a; Secure; HttpOnly; SameSite=Lax"], True)
        self.assertEqual(cookies[0]["name"], "session")
        self.assertTrue(cookies[0]["secure"])
        self.assertTrue(cookies[0]["http_only"])
        self.assertEqual(cookies[0]["same_site"], "Lax")

    def test_missing_headers_reduce_score(self):
        result = _evaluate({}, [], "https", [], {"verified": True})
        self.assertLess(result["score"], 100)
        self.assertTrue(any("Transport" in item["title"] for item in result["findings"]))

    @patch("site_audit.audit._tls_details", return_value={"version": "TLSv1.3", "verified": True})
    @patch("site_audit.audit._fetch")
    @patch("site_audit.audit._check_destination")
    def test_report_follows_redirect_and_preserves_final_response(self, check_destination, fetch, tls):
        fetch.side_effect = [
            {"status": 301, "headers": {}, "set_cookies": [], "location": "/home"},
            {"status": 200, "headers": {"X-Content-Type-Options": "nosniff"}, "set_cookies": [], "location": None},
        ]
        report = audit_site("https://example.com")
        self.assertEqual(report["url"], "https://example.com/home")
        self.assertEqual(report["status"], 200)
        self.assertEqual(len(report["redirects"]), 1)
        self.assertEqual(check_destination.call_count, 2)


if __name__ == "__main__":
    unittest.main()
