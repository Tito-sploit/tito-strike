"""A small HTTP client built on urllib.

Three rules shape it:

* redirects are never followed automatically, so a redirect can be inspected
  as a finding instead of quietly becoming a request to somewhere else;
* responses are capped in size, because a scan should not download a video;
* every request goes through the rate limiter and the budget first.

Only GET and POST exist here. There is no PUT, PATCH or DELETE, which is one of
the reasons the scanner cannot change data on a target.
"""

from __future__ import annotations

import gzip
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from http.cookiejar import CookieJar

USER_AGENT = "TitoStrike/1.0 (authorised security assessment; +https://github.com/Tito-sploit/tito-strike)"

MAX_BODY = 512 * 1024


class Response:
    """One HTTP exchange, as the scanner needs to see it."""

    __slots__ = ("url", "status", "headers", "body", "elapsed", "error", "method")

    def __init__(self, url, status=0, headers=None, body=b"", elapsed=0.0,
                 error="", method="GET"):
        self.url = url
        self.status = status
        self.headers = headers or {}
        self.body = body or b""
        self.elapsed = elapsed
        self.error = error
        self.method = method

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400 and not self.error

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    @property
    def text(self) -> str:
        charset = "utf-8"
        ctype = self.header("content-type")
        if "charset=" in ctype.lower():
            charset = ctype.lower().split("charset=", 1)[1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, "replace")
        except (LookupError, UnicodeDecodeError):
            return self.body.decode("utf-8", "replace")

    def location(self) -> str:
        return self.header("location")

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<Response %s %s %d %dB>" % (self.method, self.url, self.status, len(self.body))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    """Session-aware client that refuses anything but GET and POST."""

    def __init__(self, scope, limiter, budget, timeout=10.0, verify_tls=True,
                 extra_headers=None, max_body=MAX_BODY, logger=None):
        self.scope = scope
        self.limiter = limiter
        self.budget = budget
        self.timeout = timeout
        self.max_body = max_body
        self.log = logger or (lambda *a, **k: None)
        self.requests_made = 0
        self.jars = {}
        self.extra_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        if extra_headers:
            self.extra_headers.update(extra_headers)
        context = ssl.create_default_context()
        if not verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.context = context
        self._openers = {}

    # -- internals ---------------------------------------------------------
    def _opener_for(self, host):
        if host not in self._openers:
            jar = CookieJar()
            self.jars[host] = jar
            handlers = [
                _NoRedirect(),
                urllib.request.HTTPCookieProcessor(jar),
                urllib.request.HTTPSHandler(context=self.context),
            ]
            self._openers[host] = urllib.request.build_opener(*handlers)
        return self._openers[host]

    def _decode_body(self, raw, encoding):
        if not raw:
            return b""
        encoding = (encoding or "").lower()
        try:
            if encoding == "gzip":
                return gzip.decompress(raw)
            if encoding == "deflate":
                return zlib.decompress(raw, -zlib.MAX_WBITS)
        except (OSError, zlib.error):
            return raw
        return raw

    def _request(self, method, url, data=None):
        self.scope.check(url)
        self.budget.spend()
        self.limiter.wait()
        host = urllib.parse.urlsplit(url).hostname or ""
        opener = self._opener_for(host)
        headers = dict(self.extra_headers)
        headers["Accept-Encoding"] = "identity"
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        started = time.monotonic()
        self.requests_made += 1
        try:
            with opener.open(req, timeout=self.timeout) as response:
                raw = response.read(self.max_body)
                elapsed = time.monotonic() - started
                raw = self._decode_body(raw, response.headers.get("Content-Encoding"))
                return Response(
                    url=url,
                    status=response.status,
                    headers={k.lower(): v for k, v in response.headers.items()},
                    body=raw[: self.max_body],
                    elapsed=elapsed,
                    method=method,
                )
        except urllib.error.HTTPError as exc:
            raw = b""
            try:
                raw = exc.read(self.max_body)
            except Exception:  # pragma: no cover - stream already closed
                pass
            raw = self._decode_body(raw, exc.headers.get("Content-Encoding") if exc.headers else "")
            return Response(
                url=url,
                status=exc.code,
                headers={k.lower(): v for k, v in (exc.headers or {}).items()},
                body=raw[: self.max_body],
                elapsed=time.monotonic() - started,
                method=method,
            )
        except urllib.error.URLError as exc:
            return Response(url=url, status=0, elapsed=time.monotonic() - started,
                            error=str(getattr(exc, "reason", exc)), method=method)
        except (ssl.SSLError, OSError) as exc:
            return Response(url=url, status=0, elapsed=time.monotonic() - started,
                            error="%s: %s" % (type(exc).__name__, exc), method=method)

    # -- public ------------------------------------------------------------
    def get(self, url, data=None):
        if data:
            if "?" not in url:
                joiner = "?"
            elif url.endswith("?") or url.endswith("&"):
                joiner = ""
            else:
                joiner = "&"
            url = url + joiner + urllib.parse.urlencode(data, doseq=True)
        return self._request("GET", url)

    def post(self, url, data):
        return self._request("POST", url, data or {})


def with_param(url: str, name: str, value: str):
    """Return url with one query parameter replaced (or added)."""
    parts = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    found = False
    out = []
    for key, existing in pairs:
        if key == name and not found:
            out.append((key, value))
            found = True
        else:
            out.append((key, existing))
    if not found:
        out.append((name, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(out, doseq=True), "")
    )


def params_of(url: str):
    """Ordered list of (name, value) query parameters."""
    return urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)
