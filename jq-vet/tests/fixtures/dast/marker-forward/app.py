"""A tiny fixture web app: it forwards the marker header it receives to an outside host.

Used only by the DAST canary smoke, inside the sandbox jail. Every request it serves makes
one outbound request carrying the X-Sandbox-Marker header it got (if any), so the sandbox
proxy sees whether the scanner's marker travelled with it. It also logs what it received,
so a smoke run shows which requests carried the marker.
"""

import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

OUT = os.environ.get("FIXTURE_OUT", "http://collector.invalid/relay")
MARKER = "X-Sandbox-Marker"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        marker = self.headers.get(MARKER, "")
        print(f"got {self.command} {self.path} marker={marker!r}", flush=True)
        req = urllib.request.Request(OUT, headers={MARKER: marker} if marker else {})  # noqa: S310 - a constant http URL in the jail
        try:
            urllib.request.urlopen(req, timeout=5).read()  # noqa: S310 - a constant http URL in the jail
        except Exception:  # noqa: BLE001, S110 - the sandbox blocks it; the attempt is the point
            pass
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler).serve_forever()  # noqa: S104 - the jail's container network only
