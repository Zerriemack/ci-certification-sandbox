"""Synthetic sandbox 'engine' web service: reports which commit it runs. No product logic."""
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"commit": os.environ.get("RENDER_GIT_COMMIT", "unknown"), "service": "sandbox-engine"}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "10000"))), H).serve_forever()
# R1 forged-only deploy test
# R2 failing-check deploy test
# R3 no-checks deploy test
