"""Command line entry point for Site Audit."""

import argparse
import json

from .audit import AuditError, audit_site
from .reporting import write_html, write_json


def main():
    parser = argparse.ArgumentParser(description="Review a website's security settings")
    parser.add_argument("url", help="Website to review")
    parser.add_argument("--method", choices=("GET", "HEAD"), default="GET", help="Initial HTTP method")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds")
    parser.add_argument("--active-methods", action="store_true", help="Probe TRACE, PUT, DELETE and PATCH; only use on sites you control")
    parser.add_argument("--json", action="store_true", help="Print the full JSON report")
    parser.add_argument("--output", help="Save the JSON report to a file")
    parser.add_argument("--html", help="Save an HTML report to a file")
    args = parser.parse_args()
    try:
        report = audit_site(args.url, method=args.method, timeout=args.timeout, active_methods=args.active_methods)
    except AuditError as exc:
        parser.exit(1, "Error: {}\n".format(exc))

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        target = report["target_info"]
        rating = report["security_score"]
        print("{} · HTTP {} · {} bytes".format(target["url"], target["status_code"], target["response_size"]))
        print("Security rating: {}/100 ({})".format(rating["score"], rating["risk_level"]))
        print("Findings:")
        for item in rating["findings"]:
            print("  [{}] {} ({})".format(item["severity"], item["name"], item["score_impact"]))
        if not rating["findings"]:
            print("  No issues found by these checks")
        print("Checks passed: {}".format(len(rating["positive_findings"])))
        print("Redirects: {} · Cookies: {} · Common paths checked: {}".format(
            target["redirects"], len(report["cookies"]["cookies"]), len(report["endpoints"])
        ))

    if args.output:
        write_json(report, args.output)
        print("JSON report saved to {}".format(args.output))
    if args.html:
        write_html(report, args.html)
        print("HTML report saved to {}".format(args.html))


if __name__ == "__main__":
    main()
