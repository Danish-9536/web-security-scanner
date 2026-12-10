"""Local web interface for Site Audit. Run with: python web.py"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from site_audit.audit import AuditError, NetworkError, audit_site


PAGE = Path(__file__).with_name("index.html").read_bytes()
MAX_REQUEST_BYTES = 4096


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, data, content_type="application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, payload):
        self._send(status, json.dumps(payload).encode("utf-8"))

    def do_GET(self):
        if self.path == "/":
            self._send(200, PAGE, "text/html; charset=utf-8")
        elif self.path == "/health":
            self._json(200, {"status": "ok"})
        else:
            self._json(404, {"error": "Page not found"})

    def do_POST(self):
        if self.path != "/api/scan":
            self._json(404, {"error": "Page not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_REQUEST_BYTES:
                raise AuditError("Request body must be under 4 KB.")
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise AuditError("Send a JSON object with a website address.")
            method = payload.get("method", "GET")
            timeout = payload.get("timeout", 10)
            active = payload.get("active_methods", False)
            if not isinstance(active, bool):
                raise AuditError("Active method checks must be true or false.")
            self._json(200, audit_site(payload.get("url"), method=method, timeout=timeout, active_methods=active))
        except NetworkError as exc:
            self._json(502, {"error": str(exc)})
        except (AuditError, ValueError) as exc:
            self._json(400, {"error": str(exc)})


def main():
    port = int(os.environ.get("PORT", "5000"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("Site Audit is running at http://127.0.0.1:{}".format(port), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
