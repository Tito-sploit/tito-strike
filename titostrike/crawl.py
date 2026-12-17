"""Crawler: finds pages, query parameters and forms inside the target scope.

The crawler is breadth first, same-origin, and deliberately timid: it skips
anything whose path looks like it changes state (logout, delete, checkout,
unsubscribe and friends), it never submits a form unless POST testing was
explicitly enabled, and it honours robots.txt unless told not to.
"""

from __future__ import annotations

import re
import urllib.parse
from collections import deque
from html.parser import HTMLParser

from . import safety

SKIP_SCHEMES = ("mailto:", "javascript:", "tel:", "data:", "ftp:", "file:", "sms:")

# Form fields that carry a file or a credential: never fuzzed.
SKIP_INPUT_TYPES = ("file", "password", "hidden", "submit", "button", "reset", "image")
SKIP_INPUT_NAMES = (
    "password", "passwd", "pwd", "pass", "token", "csrf", "csrf_token",
    "_token", "authenticity_token", "otp", "captcha", "credit", "card",
    "cvv", "cvc", "ssn",
)


class Point:
    """One place a parameter can be tested."""

    __slots__ = ("kind", "url", "method", "param", "value", "params", "source")

    def __init__(self, kind, url, method, param, value, params, source=""):
        self.kind = kind
        self.url = url
        self.method = method
        self.param = param
        self.value = value
        self.params = params
        self.source = source

    @property
    def label(self) -> str:
        return "%s %s [%s]" % (self.method, self.url, self.param)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<Point %s>" % self.label


class PageParser(HTMLParser):
    """Collects links, forms and the page title from one HTML page."""

    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.links = []
        self.forms = []
        self.title = ""
        self._in_title = False
        self._form = None
        self._textarea = None

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag in ("a", "area") and attrs.get("href"):
            self.links.append(attrs["href"].strip())
        elif tag == "form":
            self._form = {
                "action": attrs.get("action", "").strip(),
                "method": (attrs.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "select") and self._form is not None:
            name = attrs.get("name", "").strip()
            itype = (attrs.get("type") or "text").lower()
            if name:
                self._form["inputs"].append(
                    {"name": name, "type": itype, "value": attrs.get("value", "")}
                )
        elif tag == "textarea" and self._form is not None:
            self._textarea = attrs.get("name", "").strip()
            if self._textarea:
                self._form["inputs"].append(
                    {"name": self._textarea, "type": "textarea", "value": ""}
                )

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            self._form = None
        elif tag == "textarea":
            self._textarea = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def normalize(url: str, base: str = "") -> str:
    """Absolute, fragment-free URL, or '' when it is not a web page link."""
    url = (url or "").strip()
    if not url or url.startswith("#"):
        return ""
    low = url.lower()
    if low.startswith(SKIP_SCHEMES):
        return ""
    joined = urllib.parse.urljoin(base, url) if base else url
    parts = urllib.parse.urlsplit(joined)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    path = parts.path or "/"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def parse_robots(text: str):
    """Disallow rules that apply to everyone."""
    rules = []
    applies = False
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, value = line.split(":", 1)
        field = field.strip().lower()
        value = value.strip()
        if field == "user-agent":
            applies = value == "*"
        elif field == "disallow" and applies and value:
            rules.append(value)
    return rules


def allowed_by_robots(path: str, rules) -> bool:
    for rule in rules:
        prefix = rule.split("*", 1)[0]
        if rule == "/" or (prefix and path.startswith(prefix)):
            return False
    return True


def form_points(form, page_url, allow_post=False):
    """Turn a parsed form into testable points, or nothing when it is unsafe."""
    action = normalize(form["action"] or page_url, page_url) or page_url
    method = form["method"].upper()
    if method not in ("GET", "POST"):
        return []
    if safety.looks_destructive(action):
        return []
    fields = []
    for item in form["inputs"]:
        if item["type"] in SKIP_INPUT_TYPES:
            continue
        name = item["name"]
        if any(word in name.lower() for word in SKIP_INPUT_NAMES):
            continue
        fields.append((name, item["value"]))
    if not fields:
        return []
    if method == "POST" and not allow_post:
        return []
    if method == "POST":
        # A form with no text-like field is not a search form; leave it alone.
        if not any(item["type"] in ("text", "search", "url", "email", "textarea", "")
                   for item in form["inputs"]):
            return []
    points = []
    for name, value in fields:
        points.append(
            Point(
                kind="form",
                url=action,
                method=method,
                param=name,
                value=value,
                params=fields,
                source=page_url,
            )
        )
    return points


def query_points(url):
    points = []
    params = [(k, v) for k, v in urllib.parse.parse_qsl(
        urllib.parse.urlsplit(url).query, keep_blank_values=True)]
    for name, value in params:
        points.append(
            Point(kind="query", url=url, method="GET", param=name, value=value,
                  params=params, source=url)
        )
    return points


class CrawlResult:
    def __init__(self):
        self.pages = []
        self.points = []
        self.skipped = []
        self.robots_rules = []
        self.forms_seen = 0
        self.post_forms_skipped = 0


def crawl(client, scope, start_url, max_pages=150, max_depth=3, respect_robots=True,
          allow_post=False, logger=None):
    """Breadth-first crawl of the target, returning pages and injection points."""
    log = logger or (lambda *a, **k: None)
    result = CrawlResult()

    if respect_robots:
        robots_url = urllib.parse.urljoin(scope.base_url + "/", "/robots.txt")
        if scope.contains(robots_url):
            try:
                response = client.get(robots_url)
                if response.status == 200 and "text" in response.header("content-type").lower() or \
                        (response.status == 200 and len(response.body) < 65536):
                    result.robots_rules = parse_robots(response.text)
            except safety.StrikeError:
                raise
            except Exception as exc:  # pragma: no cover - network noise
                log("robots.txt unreadable: %s" % exc)

    seen = set()
    queue = deque([(start_url, 0)])
    while queue:
        url, depth = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        if len(result.pages) >= max_pages:
            break
        path = urllib.parse.urlsplit(url).path or "/"
        if respect_robots and not allowed_by_robots(path, result.robots_rules):
            result.skipped.append((url, "robots.txt"))
            continue
        if not safety.crawlable_url(path):
            result.skipped.append((url, "not a page"))
            continue
        if safety.looks_destructive(url):
            result.skipped.append((url, "looks state-changing"))
            continue

        response = client.get(url)
        if response.error:
            result.skipped.append((url, response.error))
            continue
        if response.status >= 400:
            # An error page still takes parameters, and a parameter that breaks
            # the page is exactly what we want to test. Record it, follow nothing.
            result.skipped.append((url, "HTTP %d (parameters still tested)" % response.status))
            result.points.extend(query_points(url))
            result.pages.append({
                "url": url, "status": response.status,
                "content_type": response.header("content-type").lower(),
                "length": len(response.body), "title": "", "params": [
                    name for name, _ in urllib.parse.parse_qsl(
                        urllib.parse.urlsplit(url).query, keep_blank_values=True)],
                "forms": 0, "depth": depth,
            })
            continue
        ctype = response.header("content-type").lower()
        page = {
            "url": url,
            "status": response.status,
            "content_type": ctype,
            "length": len(response.body),
            "title": "",
            "params": [name for name, _ in urllib.parse.parse_qsl(
                urllib.parse.urlsplit(url).query, keep_blank_values=True)],
            "forms": 0,
            "depth": depth,
        }
        result.points.extend(query_points(url))
        if "html" in ctype or not ctype:
            parser = PageParser()
            try:
                parser.feed(response.text)
                parser.close()
            except Exception as exc:  # pragma: no cover - malformed HTML
                log("could not parse %s: %s" % (url, exc))
            page["title"] = " ".join(parser.title.split())[:120]
            result.pages.append(page)
            for form in parser.forms:
                result.forms_seen += 1
                points = form_points(form, url, allow_post=allow_post)
                if points:
                    page["forms"] += 1
                    result.points.extend(points)
                elif form["method"] == "post" and not allow_post:
                    result.post_forms_skipped += 1
            if depth < max_depth:
                for link in parser.links:
                    target = normalize(link, url)
                    if not target or target in seen:
                        continue
                    if not scope.contains(target):
                        continue
                    queue.append((target, depth + 1))
        else:
            result.pages.append(page)

    # Deduplicate points on (method, url, param).
    unique = {}
    for point in result.points:
        unique.setdefault((point.method, point.url, point.param), point)
    result.points = list(unique.values())
    return result
