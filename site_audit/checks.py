"""Turn observed HTTP metadata into security observations and a rating."""

import re


HEADER_NAMES = {
    "Strict-Transport-Security": "HSTS",
    "Content-Security-Policy": "CSP",
    "X-Content-Type-Options": "X-Content-Type-Options",
    "X-Frame-Options": "X-Frame-Options",
}


def folded_headers(headers):
    return {key.lower(): value for key, value in headers.items()}


def review_headers(headers):
    folded = folded_headers(headers)
    return {
        label: {"status": "Present" if folded.get(name.lower()) else "Missing", "value": folded.get(name.lower())}
        for name, label in HEADER_NAMES.items()
    }


def review_cookies(raw_values):
    items = []
    for raw in raw_values:
        parts = [segment.strip() for segment in raw.split(";")]
        name = parts[0].partition("=")[0] or "unnamed"
        attributes = {segment.partition("=")[0].strip().lower(): segment.partition("=")[2].strip() for segment in parts[1:]}
        items.append({
            "name": name,
            "secure": "secure" in attributes,
            "httponly": "httponly" in attributes,
            "samesite": attributes.get("samesite") or None,
        })
    return {"status": "Cookies analyzed" if items else "No cookies found", "cookies": items}


def review_cors(headers):
    folded = folded_headers(headers)
    origin = folded.get("access-control-allow-origin")
    credentials = folded.get("access-control-allow-credentials")
    findings = []
    if origin == "*":
        findings.append({"name": "Wildcard CORS origin", "severity": "Medium", "description": "Any origin is allowed."})
        if (credentials or "").lower() == "true":
            findings.append({"name": "Wildcard CORS with credentials", "severity": "High", "description": "Credentials are enabled alongside a wildcard origin."})
    return {
        "status": "warning" if findings else "secure",
        "allow_origin": origin,
        "allow_credentials": credentials,
        "allow_methods": folded.get("access-control-allow-methods"),
        "findings": findings,
    }


def review_technology(headers):
    folded = folded_headers(headers)
    names = ("Server", "X-Powered-By", "X-AspNet-Version")
    items = [{"source": name, "value": folded[name.lower()]} for name in names if folded.get(name.lower())]
    return {"status": "identified" if items else "not_identified", "technology_count": len(items), "technologies": items}


def review_disclosure(headers):
    folded = folded_headers(headers)
    names = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version")
    exposed = {name: folded[name.lower()] for name in names if folded.get(name.lower())}
    findings = []
    for name, value in exposed.items():
        version = bool(re.search(r"\d", value))
        findings.append({
            "name": "Version information disclosure" if version else "Technology information disclosure",
            "severity": "Medium" if version else "Low",
            "description": "{} exposes {}.".format(name, value),
        })
    return {"status": "warning" if findings else "secure", "exposed_headers": exposed, "findings": findings}


def rate_report(report):
    findings = []
    passed = []

    def issue(name, severity, description, points):
        findings.append({"name": name, "severity": severity, "description": description, "score_impact": -points})

    for key, name, severity, description, points in (
        ("HSTS", "Missing HSTS header", "High", "HTTP Strict Transport Security is not present.", 15),
        ("CSP", "Missing Content Security Policy", "High", "A Content Security Policy is not present.", 15),
        ("X-Content-Type-Options", "Missing X-Content-Type-Options", "Medium", "MIME type sniffing protection is not present.", 10),
        ("X-Frame-Options", "Missing X-Frame-Options", "Medium", "Framing protection is not present.", 10),
    ):
        if report["security_headers"][key]["status"] == "Present":
            passed.append("{} header is present".format(key))
        else:
            issue(name, severity, description, points)

    if report["target_info"]["url"].startswith("https://"):
        passed.append("HTTPS connection is in use")
        tls = report["tls"]
        if tls.get("certificate_valid"):
            passed.append("TLS certificate is valid")
        else:
            issue("Invalid TLS certificate", "High", "The certificate could not be verified.", 25)
        if tls.get("hostname_valid"):
            passed.append("TLS hostname validation passed")
        else:
            issue("TLS hostname validation failed", "High", "The certificate does not match the hostname.", 25)
    else:
        issue("Insecure HTTP connection", "High", "The final page uses HTTP.", 20)

    methods = report["methods"]
    trace = methods.get("method_tests", {}).get("TRACE", {})
    if "TRACE" in methods.get("allowed_methods", []) or trace.get("allowed"):
        issue("TRACE method enabled", "High", "TRACE may expose request information.", 15)
    elif methods.get("status") == "success":
        passed.append("TRACE method is not exposed in the Allow header")

    for cookie in report["cookies"]["cookies"]:
        for field, name, points in (("secure", "Secure", 10), ("httponly", "HttpOnly", 10), ("samesite", "SameSite", 5)):
            if not cookie[field]:
                issue("Cookie '{}' missing {}".format(cookie["name"], name), "Medium" if points == 10 else "Low", "The cookie lacks the {} attribute.".format(name), points)
    if not report["cookies"]["cookies"]:
        passed.append("No cookies were detected")

    if report["redirects"]["security_status"] == "Warning":
        issue("HTTPS to HTTP redirect downgrade", "High", "A redirect moves from HTTPS to HTTP.", 20)
    else:
        passed.append("No HTTPS to HTTP redirect downgrade detected")

    for item in report["information_disclosure"]["findings"]:
        points = 5 if item["severity"] == "Medium" else 2
        issue(item["name"], item["severity"], item["description"], points)
    if not report["information_disclosure"]["findings"]:
        passed.append("No technology information was disclosed")

    score = max(0, 100 + sum(item["score_impact"] for item in findings))
    risk = "Low Risk" if score >= 85 else "Medium Risk" if score >= 50 else "High Risk"
    findings.sort(key=lambda item: ("High", "Medium", "Low").index(item["severity"]))
    return {"score": score, "risk_level": risk, "findings": findings, "positive_findings": passed}
