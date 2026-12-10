# Web Security Scanner · Site Audit

A website security scanner built with Python's standard library. It provides a local web dashboard, a command line tool, and JSON and HTML reports. Only scan websites you own or are authorized to test.

## Included checks

- GET and HEAD requests, configurable timeout, response status and size
- HSTS, Content Security Policy, X-Content-Type-Options, and X-Frame-Options
- Redirect chains and HTTPS-to-HTTP downgrade detection
- OPTIONS and Allow-header inspection; optional TRACE, PUT, DELETE, and PATCH tests
- Secure, HttpOnly, and SameSite cookie attributes
- TLS version, certificate validity, hostname validation, and certificate dates
- Server and framework hints, version information disclosure, and CORS headers
- robots.txt disallow rules and common paths (`/admin`, `/login`, `/api`, `/dashboard`, `/sitemap.xml`)
- A score from 0 to 100 with findings, risk level, and passed checks
- Concurrent status checks through `site_audit.batch.run_async_scan`

## Run the web interface

Requires Python 3.9 or newer. No packages need to be installed.

```bash
python3 web.py
```

Open <http://127.0.0.1:5000>. The dashboard shows the score, findings, passed checks, detailed results, and a JSON download.

## Run from the command line

```bash
python3 -m site_audit https://example.com
python3 -m site_audit https://example.com --method HEAD --timeout 5 --json
python3 -m site_audit https://example.com --output report.json --html report.html
```

The optional `--active-methods` flag tests TRACE, PUT, DELETE, and PATCH. Those requests can change data on a target, so they are off by default and should only be used on systems you control. Private and local network addresses are blocked by default. Set `ALLOW_PRIVATE_TARGETS=1` only when you intentionally want to test one from your own machine.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

The score is a quick configuration summary, not a vulnerability assessment or proof that a site is secure.
