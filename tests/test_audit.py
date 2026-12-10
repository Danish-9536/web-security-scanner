import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from site_audit.audit import AuditError, _method_report, audit_site, normalize_target
from site_audit.batch import run_async_scan
from site_audit.checks import review_cookies, review_cors, review_disclosure, review_headers
from site_audit.reporting import write_html, write_json


class InputTests(unittest.TestCase):
    def test_adds_https_to_plain_host(self):
        self.assertEqual(normalize_target("example.com"), "https://example.com/")

    def test_rejects_bad_urls(self):
        for value in ("", "ftp://example.com", "https://user:pass@example.com", "https://example.com:99999"):
            with self.subTest(value=value), self.assertRaises(AuditError):
                normalize_target(value)

    def test_rejects_bad_scan_options(self):
        with self.assertRaises(AuditError):
            audit_site("https://example.com", method="DELETE")
        with self.assertRaises(AuditError):
            audit_site("https://example.com", timeout=0)


class CheckTests(unittest.TestCase):
    def test_headers_are_case_insensitive(self):
        result = review_headers({"strict-transport-security": "max-age=100", "X-FRAME-OPTIONS": "DENY"})
        self.assertEqual(result["HSTS"]["status"], "Present")
        self.assertEqual(result["X-Frame-Options"]["status"], "Present")

    def test_separate_set_cookie_values(self):
        result = review_cookies(["sid=a; Secure; HttpOnly; SameSite=Lax", "theme=light"])
        self.assertEqual(len(result["cookies"]), 2)
        self.assertTrue(result["cookies"][0]["secure"])
        self.assertFalse(result["cookies"][1]["httponly"])

    def test_cors_and_version_disclosure(self):
        self.assertEqual(review_cors({"Access-Control-Allow-Origin": "*"})["status"], "warning")
        result = review_disclosure({"Server": "SampleServer/2.0"})
        self.assertEqual(result["findings"][0]["severity"], "Medium")


class PipelineTests(unittest.TestCase):
    @patch("site_audit.audit._check_destination")
    @patch("site_audit.audit._request")
    def test_active_method_probes_are_opt_in(self, request, destination):
        request.side_effect = lambda url, method, timeout, max_bytes=0: {
            "status": 200 if method == "OPTIONS" else 405,
            "headers": {"Allow": "GET, HEAD, TRACE"} if method == "OPTIONS" else {},
        }
        passive = _method_report("https://example.com/", 5, False)
        self.assertEqual(request.call_count, 1)
        self.assertFalse(passive["method_tests"]["PUT"]["tested"])
        active = _method_report("https://example.com/", 5, True)
        self.assertEqual(request.call_count, 6)
        self.assertTrue(active["method_tests"]["PUT"]["tested"])
        self.assertIn("TRACE", active["allowed_methods"])

    @patch("site_audit.audit._tls_details", return_value={"status": "success", "certificate_valid": True, "hostname_valid": True})
    @patch("site_audit.audit._check_destination")
    @patch("site_audit.audit._request")
    def test_full_report_has_all_sections(self, request, destination, tls):
        def response(url, method, timeout, max_bytes=2_000_000):
            if url.endswith("/robots.txt"):
                return {"status": 200, "headers": {}, "set_cookies": [], "location": None, "body": b"User-agent: *\nDisallow: /private", "response_size": 31}
            if method == "OPTIONS":
                return {"status": 200, "headers": {"Allow": "GET, HEAD"}, "set_cookies": [], "location": None, "body": b"", "response_size": 0}
            if url.endswith("/"):
                return {"status": 200, "headers": {"Server": "Test/1.0", "Content-Type": "text/html", "Access-Control-Allow-Origin": "*"}, "set_cookies": ["sid=a"], "location": None, "body": b"hello", "response_size": 5}
            return {"status": 404, "headers": {}, "set_cookies": [], "location": None, "body": b"", "response_size": 0}

        request.side_effect = response
        report = audit_site("https://example.com")
        self.assertEqual(report["target_info"]["status_code"], 200)
        self.assertEqual(len(report["endpoints"]), 5)
        self.assertEqual(report["robots"]["disallowed_paths"], ["/private"])
        self.assertEqual(report["cors"]["status"], "warning")
        self.assertEqual(report["technology"]["technology_count"], 1)
        self.assertEqual(report["information_disclosure"]["status"], "warning")
        self.assertEqual(report["methods"]["method_tests"]["DELETE"]["tested"], False)
        self.assertTrue(report["security_score"]["findings"])
        self.assertLess(report["security_score"]["score"], 100)

    @patch("site_audit.audit._tls_details", return_value={"status": "success", "certificate_valid": True, "hostname_valid": True})
    @patch("site_audit.audit._check_destination")
    @patch("site_audit.audit._request")
    def test_redirect_downgrade_is_reported(self, request, destination, tls):
        def response(url, method, timeout, max_bytes=2_000_000):
            if url == "https://example.com/" and method == "GET":
                return {"status": 302, "headers": {}, "set_cookies": [], "location": "http://example.com/", "body": b"", "response_size": 0}
            return {"status": 200, "headers": {}, "set_cookies": [], "location": None, "body": b"", "response_size": 0}

        request.side_effect = response
        report = audit_site("https://example.com")
        self.assertEqual(report["redirects"]["security_status"], "Warning")
        self.assertEqual(report["target_info"]["url"], "http://example.com/")

    @patch("site_audit.batch._status", return_value=200)
    def test_concurrent_status_check(self, status):
        result = run_async_scan(["https://example.com", "https://example.org"], 2)
        self.assertEqual([item["status"] for item in result], [200, 200])


class ReportingTests(unittest.TestCase):
    def test_json_and_html_reports(self):
        report = {
            "target_info": {"url": "https://example.com/?q=<x>", "status_code": 200, "method": "GET"},
            "security_score": {"score": 90, "risk_level": "Low Risk", "findings": [], "positive_findings": ["HTTPS in use"]},
        }
        with tempfile.TemporaryDirectory() as temp:
            json_path = Path(temp) / "report.json"
            html_path = Path(temp) / "report.html"
            write_json(report, json_path)
            write_html(report, html_path)
            self.assertIn('"score": 90', json_path.read_text())
            self.assertIn("&lt;x&gt;", html_path.read_text())


if __name__ == "__main__":
    unittest.main()
