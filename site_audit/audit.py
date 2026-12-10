"""Fetch one page and review security signals exposed by its response."""

import ipaddress
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


MAX_REDIRECTS = 5
MAX_BODY_BYTES = 2_000_000


class AuditError(Exception):
    """An input or connection problem that can be shown to the user."""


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


def _fetch(url, timeout):
    opener = build_opener(_NoAutomaticRedirects())
    request = Request(url, headers={"User-Agent": "SiteAudit/1.0", "Accept": "text/html,*/*;q=0.8"})
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as exc:
        response = exc
    except (URLError, OSError, TimeoutError) as exc:
        raise AuditError("Could not connect to the website: {}".format(exc.reason if isinstance(exc, URLError) else exc)) from exc

    with response:
        headers = response.headers
        response.read(MAX_BODY_BYTES + 1)
        return {
            "status": response.status,
            "headers": dict(headers.items()),
            "set_cookies": headers.get_all("Set-Cookie", []),
            "location": headers.get("Location"),
        }


def _tls_details(hostname, port, timeout):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as secure:
                certificate = secure.getpeercert()
                expires = ssl.cert_time_to_seconds(certificate["notAfter"])
                return {
                    "version": secure.version(),
                    "valid_until": datetime.fromtimestamp(expires, timezone.utc).date().isoformat(),
                    "verified": True,
                }
    except (OSError, ssl.SSLError, KeyError, ValueError) as exc:
        return {"verified": False, "error": str(exc)}


def _cookie_review(raw_cookies, is_https):
    reviewed = []
    for cookie in raw_cookies:
        pieces = [piece.strip() for piece in cookie.split(";")]
        name = pieces[0].partition("=")[0].strip() or "unnamed"
        attributes = {piece.partition("=")[0].strip().lower(): piece.partition("=")[2].strip() for piece in pieces[1:]}
        reviewed.append({
            "name": name,
            "secure": "secure" in attributes,
            "http_only": "httponly" in attributes,
            "same_site": attributes.get("samesite") or None,
            "secure_relevant": is_https,
        })
    return reviewed


def _evaluate(headers, cookies, scheme, redirects, tls):
    folded = {name.lower(): value for name, value in headers.items()}
    checks = [
        ("Content Security Policy", "content-security-policy", 15),
        ("Content type protection", "x-content-type-options", 10),
        ("Referrer Policy", "referrer-policy", 5),
    ]
    if scheme == "https":
        checks.append(("HTTP Strict Transport Security", "strict-transport-security", 15))

    findings = []
    for title, header, points in checks:
        if not folded.get(header):
            findings.append({"title": "Missing " + title, "severity": "medium", "points": points})

    if not folded.get("x-frame-options") and "frame-ancestors" not in folded.get("content-security-policy", "").lower():
        findings.append({"title": "No framing protection detected", "severity": "medium", "points": 10})

    for cookie in cookies:
        if scheme == "https" and not cookie["secure"]:
            findings.append({"title": "Cookie {} lacks Secure".format(cookie["name"]), "severity": "medium", "points": 8})
        if not cookie["http_only"]:
            findings.append({"title": "Cookie {} lacks HttpOnly".format(cookie["name"]), "severity": "low", "points": 5})
        if not cookie["same_site"]:
            findings.append({"title": "Cookie {} lacks SameSite".format(cookie["name"]), "severity": "low", "points": 5})

    if any(urlsplit(hop["from"]).scheme == "https" and urlsplit(hop["to"]).scheme == "http" for hop in redirects):
        findings.append({"title": "Redirect downgrades HTTPS to HTTP", "severity": "high", "points": 20})
    if scheme == "https" and not tls.get("verified", False):
        findings.append({"title": "TLS certificate could not be verified", "severity": "high", "points": 20})

    score = max(0, 100 - sum(item["points"] for item in findings))
    return {"score": score, "findings": findings}


def audit_site(target, timeout=8):
    """Return a JSON-friendly report from a small number of passive requests."""
    url = normalize_target(target)
    if not isinstance(timeout, (int, float)) or not 1 <= timeout <= 30:
        raise AuditError("Timeout must be between 1 and 30 seconds.")

    hops = []
    seen = set()
    for _ in range(MAX_REDIRECTS + 1):
        if url in seen:
            raise AuditError("The website has a redirect loop.")
        seen.add(url)
        _check_destination(url)
        response = _fetch(url, timeout)
        if response["status"] in (301, 302, 303, 307, 308) and response["location"]:
            next_url = normalize_target(urljoin(url, response["location"]))
            hops.append({"from": url, "to": next_url, "status": response["status"]})
            url = next_url
            continue
        break
    else:
        raise AuditError("The website redirected too many times.")

    parts = urlsplit(url)
    cookies = _cookie_review(response["set_cookies"], parts.scheme == "https")
    tls = _tls_details(parts.hostname, parts.port or 443, timeout) if parts.scheme == "https" else None
    assessment = _evaluate(response["headers"], cookies, parts.scheme, hops, tls or {})
    return {
        "url": url,
        "status": response["status"],
        "headers": response["headers"],
        "redirects": hops,
        "cookies": cookies,
        "tls": tls,
        "score": assessment["score"],
        "findings": assessment["findings"],
    }
