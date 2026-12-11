"""A tiny fixture web app: a classic reflected XSS. It echoes the `q` query parameter straight
into an HTML page, unescaped.

Used only by the DAST active-scan smoke, inside the sandbox jail. ZAP's reflected-XSS rule
(40012) finds the parameter it attacks by following links its spider sees, so `/` links to
`/?q=search`; it then sends a request whose `q` carries a script tag and looks for it
unescaped in the response. Unlike OWASP Juice Shop, whose XSS is DOM-based (reflected only
inside the browser's own JavaScript, giving 40012 nothing to find), this app guarantees the
reflection. It exists to prove the rule and the policy work, not to stand in for Juice Shop's
own gap.
"""

import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            body = b'<html><body><a href="/search?q=hello">search</a></body></html>'
        elif path == "/search":
            q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
            # The deliberate bug: q goes into the page as received, not escape(q).
            body = f"<html><body><p>You searched for: {q}</p></body></html>".encode()
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    # escape is imported so a reviewer sees immediately what the fix would be.
    assert escape  # noqa: S101 - documents the intended fix; never used on the live path
    HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler).serve_forever()  # noqa: S104 - the jail's container network only
