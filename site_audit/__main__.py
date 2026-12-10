"""Command line entry point for Site Audit."""

import argparse
import json

from .audit import AuditError, audit_site


def main():
    parser = argparse.ArgumentParser(description="Review a website's response security settings")
    parser.add_argument("url", help="Website to review")
    parser.add_argument("--timeout", type=int, default=8, help="Request timeout in seconds")
    args = parser.parse_args()
    try:
        report = audit_site(args.url, args.timeout)
    except AuditError as exc:
        parser.exit(1, "Error: {}\n".format(exc))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
