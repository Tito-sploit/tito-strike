#!/usr/bin/env python3
"""A deliberately vulnerable web app, for testing Tito Strike.

It listens on 127.0.0.1 only. It is a test fixture, not an application: do not
deploy it anywhere reachable, and do not copy anything from it.

    python3 examples/vulnerable_app.py            # http://127.0.0.1:8000/
    python3 tito_strike.py http://127.0.0.1:8000 --authorized --allow-private

Each route below is broken in one specific way, so a scan should find exactly
these and nothing else:

    /                     index with links to the rest
    /search?q=            reflects the query unescaped (reflected XSS)
    /safe?q=              reflects the query HTML-encoded (correct)
    /product?id=          quote breaks a fake SQL query (error-based SQLi)
    /item?ref=            boolean condition changes the page (boolean SQLi)
    /redirect?next=       redirects anywhere it is told (open redirect)
    /fetch?url=           pretends to fetch the URL server-side (SSRF signal)
    /.env                 serves a fake environment file (exposed file)
"""

from __future__ import annotations

import html
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

INDEX = """<!doctype html><html><head><title>Vulnerable demo shop</title></head>
<body>
<h1>Vulnerable demo shop</h1>
<ul>
  <li><a href="/search?q=shoes">Search</a></li>
  <li><a href="/safe?q=shoes">Safe search</a></li>
  <li><a href="/product?id=1">Product</a></li>
  <li><a href="/item?ref=abc">Item</a></li>
  <li><a href="/redirect?next=/search">Continue</a></li>
  <li><a href="/fetch?url=https://example.com/feed">Import feed</a></li>
  <li><a href="/logout">Log out</a></li>
</ul>
<form action="/search" method="get"><input name="q" value=""><button>Go</button></form>
<form action="/search" method="post"><input name="q" value=""><button>Search</button></form>
<form action="/account/delete" method="post"><input name="id" value="1"></form>
</body></html>"""

PRODUCT = """<!doctype html><html><head><title>Product 1</title></head><body>
<h1>Product 1</h1>
<p>Our most popular item. Free shipping on orders over 500 EGP, delivered in
two to four working days across Egypt. Returns accepted within fourteen days
with the original packaging and a printed receipt.</p>
<p>Stock: 12 units in the Cairo warehouse.</p>
</body></html>"""

ITEM = """<!doctype html><html><head><title>Item</title></head><body>
<h1>Item</h1>
<p>Reference: %s</p>
<p>This item belongs to the winter collection. It is available in three sizes
and ships from the Cairo warehouse within two working days. Care instructions
are printed on the label inside the collar.</p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoShop/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the fixture quiet
        pass

    def _send(self, status, body, content_type="text/html; charset=utf-8", extra=None):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))

        if path == "/":
            return self._send(200, INDEX)
        if path == "/search":
            value = query.get("q", "")
            # broken on purpose: raw reflection
            return self._send(200, "<html><body><h1>Results for %s</h1>"
                                   "<p>3 items matched your search.</p></body></html>" % value)
        if path == "/safe":
            value = html.escape(query.get("q", ""))
            return self._send(200, "<html><body><h1>Results for %s</h1>"
                                   "<p>3 items matched your search.</p></body></html>" % value)
        if path == "/product":
            value = query.get("id", "")
            if "' AND '1'='2" in value or "AND 1=2" in value:
                return self._send(200, "<html><body><h1>No products found</h1></body></html>")
            if value.endswith("'") or "')" in value or "'||'" in value:
                return self._send(
                    500,
                    "<html><body><h1>Database error</h1><p>You have an error in your "
                    "SQL syntax; check the manual that corresponds to your MySQL "
                    "server version for the right syntax to use near '%s'</p></body></html>"
                    % html.escape(value),
                )
            return self._send(200, PRODUCT)
        if path == "/item":
            value = query.get("ref", "")
            if "' AND '1'='2" in value or "AND 1=2" in value:
                return self._send(200, "<html><body><h1>Nothing here</h1></body></html>")
            return self._send(200, ITEM % html.escape(value))
        if path == "/redirect":
            target = query.get("next", "/")
            return self._send(302, "", extra={"Location": target})
        if path == "/fetch":
            target = query.get("url", "")
            if "tito-strike-canary.example" in target:
                return self._send(
                    500,
                    "<html><body><h1>Import failed</h1><p>getaddrinfo failed for "
                    "%s: Name or service not known</p></body></html>" % html.escape(target),
                )
            return self._send(200, "<html><body><h1>Imported</h1></body></html>")
        if path == "/.env":
            return self._send(200, "APP_ENV=production\nDB_PASSWORD=hunter2\nSECRET_KEY=abc123\n",
                              content_type="text/plain")
        if path == "/logout":
            return self._send(200, "<html><body><p>You are logged out.</p></body></html>")
        # soft 404: everything else answers with the index page and HTTP 200
        return self._send(200, INDEX)


    def do_POST(self):
        parts = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        form = dict(urllib.parse.parse_qsl(body, keep_blank_values=True))
        if parts.path == "/search":
            # same broken reflection as the GET route, for POST testing
            return self._send(200, "<html><body><h1>Results for %s</h1>"
                                   "<p>3 items matched your search.</p></body></html>"
                              % form.get("q", ""))
        return self._send(405, "<html><body><p>Not allowed.</p></body></html>")


def serve(port=8000):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("vulnerable demo app on http://127.0.0.1:%d/ (localhost only)" % server.server_port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8000)
