# Site Audit

A small website security review tool built with Python's standard library. It checks one page and its redirect chain, then summarizes HTTP response headers, cookie attributes, and TLS certificate details. It makes no login attempts or state-changing requests.

## Run the web interface

Requires Python 3.9 or newer. No packages need to be installed.

```bash
python3 web.py
```

Open <http://127.0.0.1:5000> and enter a website address you are allowed to test.

## Run from the command line

```bash
python3 -m site_audit https://example.com
```

The command prints a JSON report. Private and local network addresses are blocked by default. Set `ALLOW_PRIVATE_TARGETS=1` only when you intentionally want to test one from your own machine.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

The score is a quick configuration summary, not a vulnerability assessment or proof that a site is secure.
