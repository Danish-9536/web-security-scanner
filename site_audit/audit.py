"""Network collection for the website security report."""

import ipaddress
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .checks import (
    rate_report,
    review_cookies,
    review_cors,
    review_disclosure,
    review_headers,
    review_technology,
)


MAX_REDIRECTS = 8
MAX_BODY_BYTES = 2_000_000
COMMON_PATHS = ("/admin", "/login", "/api", "/dashboard", "/sitemap.xml")
RISKY_METHODS = ("TRACE", "PUT", "DELETE", "PATCH")


class AuditError(Exception):
    """An input or connection problem that can be shown to the user."""


class NetworkError(AuditError):
    """A failed request to a validated target."""


class _NoAutomaticRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def normalize_target(value):
    if not isinstance(value, str) or not value.strip():
        raise AuditError("Enter a website address.")
    value = value.strip()
    if "://" not in value:
        value = "https://" + value

    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise AuditError("The address or port is invalid.") from exc

    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AuditError("Enter an HTTP or HTTPS website address.")
    if parts.username or parts.password:
        raise AuditError("Addresses with embedded credentials are not supported.")
    if port is not None and not 1 <= port <= 65535:
        raise AuditError("The port must be between 1 and 65535.")

    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _check_destination(url):
    if os.environ.get("ALLOW_PRIVATE_TARGETS") == "1":
        return

    parts = urlsplit(url)
    try:
        addresses = socket.getaddrinfo(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise AuditError("The website address could not be resolved.") from exc

    if not addresses or any(not ipaddress.ip_address(item[4][0].split("%")[0]).is_global for item in addresses):
        raise AuditError("Private and local network addresses are blocked by default.")


def _request(url, method, timeout, max_bytes=MAX_BODY_BYTES):
    opener = build_opener(_NoAutomaticRedirects())
    request = Request(url, method=method, headers={"User-Agent": "SiteAudit/2.0", "Accept": "*/*"})
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        response = exc
    except (URLError, OSError, TimeoutError) as exc:
        raise NetworkError("Could not connect to the website: {}".format(exc.reason if isinstance(exc, URLError) else exc)) from exc

    with response:
        headers = response.headers
        body = response.read(max_bytes + 1) if method != "HEAD" else b""
        declared_size = headers.get("Content-Length")
        return {
            "status": response.status,
            "headers": dict(headers.items()),
            "set_cookies": headers.get_all("Set-Cookie", []),
            "location": headers.get("Location"),
            "body": body[:max_bytes],
            "response_size": int(declared_size) if declared_size and declared_size.isdigit() else len(body),
        }


def _tls_details(hostname, port, timeout):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as secure:
                certificate = secure.getpeercert()
                expires = ssl.cert_time_to_seconds(certificate["notAfter"])
                return {
                    "status": "success",
                    "tls_version": secure.version(),
                    "certificate_valid": expires > datetime.now(timezone.utc).timestamp(),
                    "hostname_valid": True,
                    "valid_from": certificate.get("notBefore"),
                    "valid_until": datetime.fromtimestamp(expires, timezone.utc).date().isoformat(),
                    "subject": certificate.get("subject"),
                    "issuer": certificate.get("issuer"),
                    "subject_alt_names": certificate.get("subjectAltName", ()),
                }
    except (OSError, ssl.SSLError, KeyError, ValueError) as exc:
        return {"status": "failed", "certificate_valid": False, "hostname_valid": False, "error": str(exc)}


def _method_report(url, timeout, active_methods):
    try:
        _check_destination(url)
        options = _request(url, "OPTIONS", timeout, 0)
    except AuditError as exc:
        return {"status": "failed", "error": str(exc), "allowed_methods": [], "method_tests": {}}

    allow = next((value for key, value in options["headers"].items() if key.lower() == "allow"), None)
    allowed = [part.strip().upper() for part in allow.split(",") if part.strip()] if allow else []
    tests = {}
    for method in RISKY_METHODS:
        if not active_methods:
            tests[method] = {"status_code": None, "allowed": False, "tested": False}
            continue
        try:
            result = _request(url, method, timeout, 0)
            tests[method] = {"status_code": result["status"], "allowed": result["status"] < 400, "tested": True}
        except AuditError as exc:
            tests[method] = {"status_code": None, "allowed": False, "tested": True, "error": str(exc)}
    return {"status": "success", "allow_header": allow, "allowed_methods": allowed, "method_tests": tests, "active_tests": active_methods}


def _robots_report(url, timeout):
    parts = urlsplit(url)
    robots_url = urlunsplit((parts.scheme, parts.netloc, "/robots.txt", "", ""))
    try:
        _check_destination(robots_url)
        response = _request(robots_url, "GET", timeout, 65_536)
    except AuditError as exc:
        return {"status": "error", "robots_url": robots_url, "error": str(exc)}
    if response["status"] != 200:
        return {"status": "not_found" if response["status"] == 404 else "error", "robots_url": robots_url, "status_code": response["status"], "disallowed_paths": [], "disallowed_count": 0}
    lines = response["body"].decode("utf-8", "replace").splitlines()
    paths = [line.partition(":")[2].strip() for line in lines if line.strip().lower().startswith("disallow:")]
    paths = [path for path in paths if path]
    return {"status": "found", "robots_url": robots_url, "disallowed_paths": paths, "disallowed_count": len(paths)}


def _endpoint_report(url, timeout):
    parts = urlsplit(url)
    base = urlunsplit((parts.scheme, parts.netloc, "/", "", ""))
    results = []
    for path in COMMON_PATHS:
        endpoint_url = urljoin(base, path)
        try:
            _check_destination(endpoint_url)
            response = _request(endpoint_url, "GET", min(timeout, 5), 0)
            results.append({"endpoint": path, "url": endpoint_url, "status_code": response["status"], "reachable": response["status"] < 400})
        except AuditError as exc:
            results.append({"endpoint": path, "url": endpoint_url, "status_code": None, "reachable": False, "error": str(exc)})
    return results


def audit_site(target, method="GET", timeout=10, active_methods=False):
    """Return a full report using the same checks in the web and CLI views."""
    url = normalize_target(target)
    if method not in ("GET", "HEAD"):
        raise AuditError("Method must be GET or HEAD.")
    if not isinstance(timeout, (int, float)) or not 1 <= timeout <= 30:
        raise AuditError("Timeout must be between 1 and 30 seconds.")

    original_url = url
    hops = []
    seen = set()
    for _ in range(MAX_REDIRECTS + 1):
        if url in seen:
            raise AuditError("The website has a redirect loop.")
        seen.add(url)
        _check_destination(url)
        response = _request(url, method, timeout)
        if response["status"] in (301, 302, 303, 307, 308) and response["location"]:
            next_url = normalize_target(urljoin(url, response["location"]))
            hops.append({"url": url, "location": next_url, "status_code": response["status"]})
            url = next_url
            continue
        break
    else:
        raise AuditError("The website redirected too many times.")

    parts = urlsplit(url)
    downgrade = any(urlsplit(hop["url"]).scheme == "https" and urlsplit(hop["location"]).scheme == "http" for hop in hops)
    redirects = {
        "redirect_count": len(hops),
        "final_url": url,
        "original_scheme": urlsplit(original_url).scheme,
        "final_scheme": parts.scheme,
        "security_status": "Warning" if downgrade else "No Redirects" if not hops else "Secure Upgrade" if urlsplit(original_url).scheme == "http" and parts.scheme == "https" else "No Downgrade",
        "redirects": hops,
    }
    headers = response["headers"]
    report = {
        "target_info": {
            "url": url,
            "method": method,
            "status_code": response["status"],
            "server": next((value for key, value in headers.items() if key.lower() == "server"), "unknown"),
            "content_type": next((value for key, value in headers.items() if key.lower() == "content-type"), "unknown"),
            "redirects": len(hops),
            "response_size": response["response_size"],
        },
        "security_headers": review_headers(headers),
        "cookies": review_cookies(response["set_cookies"]),
        "tls": _tls_details(parts.hostname, parts.port or 443, timeout) if parts.scheme == "https" else {},
        "redirects": redirects,
        "methods": _method_report(url, timeout, active_methods),
        "technology": review_technology(headers),
        "information_disclosure": review_disclosure(headers),
        "cors": review_cors(headers),
        "robots": _robots_report(url, timeout),
        "endpoints": _endpoint_report(url, timeout),
    }
    report["security_score"] = rate_report(report)
    return report
