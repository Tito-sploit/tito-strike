"""The checks themselves.

Each check answers one question: can I show, from the response alone, that the
parameter I control reaches something dangerous? Nothing here extracts data,
writes data or runs a command. A finding is either proven by a differential
(response changed the way only a query result can change it), proven by a
reflection we can point at in the response, or reported as "needs review" with
the evidence attached so a human can finish the job.
"""

from __future__ import annotations

import difflib
import os
import re
import secrets
import urllib.parse

from . import payloads
from .analysis import Finding, Findings
from .http import with_param

SNIPPET = 220


def snippet(text: str, index: int, width: int = SNIPPET) -> str:
    start = max(0, index - width // 2)
    return " ".join(text[start:start + width].split())


def raw_snippet(text: str, index: int, width: int = SNIPPET) -> str:
    """Like snippet(), but keeps the original line breaks."""
    start = max(0, index - width // 2)
    return (text or "")[start:start + width].strip()


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").lower()).strip()


def similarity(first: str, second: str, limit: int = 8000) -> float:
    a = normalize_text(first)[:limit]
    b = normalize_text(second)[:limit]
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b, autojunk=False).quick_ratio()


def context_at(html: str, index: int) -> str:
    """Rough context of a reflected string: text, attribute, script or comment."""
    head = html[:index]
    open_comment = head.rfind("<!--")
    close_comment = head.rfind("-->")
    if open_comment > close_comment:
        return "comment"
    open_script = head.lower().rfind("<script")
    close_script = head.lower().rfind("</script")
    if open_script > close_script:
        return "script"
    last_open = head.rfind("<")
    last_close = head.rfind(">")
    if last_open > last_close:
        return "attribute"
    return "text"


SECRET_LINE = re.compile(r"(?m)^(\s*[A-Za-z_][A-Za-z0-9_.-]{1,40}\s*[=:]\s*)(\S.*)$")


def mask_secrets(text: str) -> str:
    """Hide values in key/value lines so a report never carries a real secret."""
    out = []
    for line in (text or "").splitlines():
        match = SECRET_LINE.match(line)
        if match and not match.group(2).startswith("//"):
            out.append(match.group(1) + "***")
        else:
            out.append(line)
    return "\n".join(out)


class Scanner:
    """Runs the checks over a set of injection points."""

    def __init__(self, client, logger=None, callback_url="", oob_log="",
                 time_based=True, max_points=None):
        self.client = client
        self.log = logger or (lambda *a, **k: None)
        self.callback_url = (callback_url or "").rstrip("/")
        self.oob_log = oob_log
        self.time_based = time_based
        self.max_points = max_points
        self.findings = Findings()
        self.tested_points = 0
        self.baselines = {}
        self.token = secrets.token_hex(3)

    # -- request helpers ---------------------------------------------------
    def build(self, point, value):
        """(method, url, form_params) for one point with one parameter replaced."""
        if point.kind == "query":
            return "GET", with_param(point.url, point.param, value), None
        params = [(k, value if k == point.param else v) for k, v in point.params]
        return point.method, point.url, params

    def send(self, point, value):
        method, url, params = self.build(point, value)
        if method == "POST":
            return self.client.post(url, params)
        if params is not None:
            return self.client.get(url, params)
        return self.client.get(url)

    def describe(self, point, value):
        method, url, params = self.build(point, value)
        if method == "POST":
            return "POST %s\n%s" % (url, urllib.parse.urlencode(params))
        return "GET %s" % url

    def baseline(self, point):
        key = (point.method, point.url, tuple(point.params))
        if key not in self.baselines:
            self.baselines[key] = self.send(point, point.value)
        return self.baselines[key]

    # -- SQL injection -----------------------------------------------------
    def check_sql_error(self, point, base):
        for payload in payloads.SQL_ERROR_PAYLOADS:
            response = self.send(point, payload)
            if response.error:
                continue
            hits = []
            for regex, label in payloads.ERROR_SQL_RE:
                match = regex.search(response.text)
                if match and not regex.search(base.text):
                    hits.append((label, match))
            if not hits:
                continue
            label, match = hits[0]
            return Finding(
                category="sql-injection",
                title="SQL injection (database error triggered)",
                severity="critical",
                confidence="confirmed",
                url=point.url,
                param=point.param,
                method=point.method,
                evidence="Payload %r produced a database error: %s\n%s"
                         % (payload, label, snippet(response.text, match.start())),
                detail=(
                    "A single quote in the %s parameter was passed into a database "
                    "query, which returned the database's own error message. That "
                    "means the value reaches the query text rather than a bound "
                    "parameter. No data was read or changed during this test: the "
                    "payload only broke the syntax." % point.param
                ),
                recommendation=(
                    "Use parameterised queries (prepared statements) for every "
                    "query, never string concatenation. Then suppress database "
                    "error text in responses and log it server-side instead."
                ),
                request=self.describe(point, payload),
                response=snippet(response.text, match.start()),
                cwe="CWE-89",
            )
        return None

    def check_sql_boolean(self, point, base):
        if base.status >= 400 or base.error:
            return None
        for true_payload, false_payload in payloads.SQL_BOOLEAN_PAIRS:
            true_response = self.send(point, (point.value or "") + true_payload)
            if true_response.error:
                continue
            false_response = self.send(point, (point.value or "") + false_payload)
            if false_response.error:
                continue
            true_sim = similarity(true_response.text, base.text)
            false_sim = similarity(false_response.text, true_response.text)
            status_shift = true_response.status != false_response.status
            if true_sim < 0.90:
                continue
            if false_sim >= 0.90 and not status_shift:
                continue
            if false_response.status >= 500 and true_response.status < 400:
                evidence_kind = "the false condition returned HTTP %d where the true condition returned %d" % (
                    false_response.status, true_response.status)
            else:
                evidence_kind = ("the true condition returned a page %.0f%% similar to the "
                                 "untouched page, the false condition only %.0f%%"
                                 % (true_sim * 100, false_sim * 100))
            return Finding(
                category="sql-injection",
                title="SQL injection (boolean-based, confirmed by differential)",
                severity="critical",
                confidence="confirmed",
                url=point.url,
                param=point.param,
                method=point.method,
                evidence=(
                    "Payload %r behaves like the normal page, payload %r does not: %s."
                    % (true_payload, false_payload, evidence_kind)
                ),
                detail=(
                    "Adding a boolean condition to the %s parameter changes the "
                    "response depending on whether the condition is true. Only a "
                    "database evaluating that condition explains the difference. "
                    "The payloads used read nothing and write nothing; the check "
                    "compares two responses, it does not extract data."
                    % point.param
                ),
                recommendation=(
                    "Use parameterised queries for every query. If an ORM is in use, "
                    "check for raw fragments built with string formatting."
                ),
                request=self.describe(point, (point.value or "") + true_payload)
                        + "\n--- versus ---\n" + self.describe(point, (point.value or "") + false_payload),
                response="true condition: HTTP %d, %d bytes\nfalse condition: HTTP %d, %d bytes"
                         % (true_response.status, len(true_response.body),
                            false_response.status, len(false_response.body)),
                cwe="CWE-89",
            )
        return None

    def check_sql_time(self, point, base):
        if not self.time_based or base.error or base.elapsed > 2.0:
            return None
        expected = payloads.SQL_TIME_SECONDS
        for template, label in payloads.SQL_TIME_PAYLOADS:
            payload = template.format(n=expected)
            response = self.send(point, (point.value or "") + payload)
            if response.error or response.elapsed < base.elapsed + expected * 0.75:
                continue
            repeat = self.send(point, (point.value or "") + payload)
            if repeat.error or repeat.elapsed < base.elapsed + expected * 0.75:
                continue
            return Finding(
                category="sql-injection",
                title="SQL injection (time-based, confirmed by repeat)",
                severity="critical",
                confidence="confirmed",
                url=point.url,
                param=point.param,
                method=point.method,
                evidence=(
                    "Payload %r delayed the response to %.1fs and %.1fs; the "
                    "untouched request answered in %.2fs. The delay reproduced on a "
                    "second attempt." % (payload, response.elapsed, repeat.elapsed, base.elapsed)
                ),
                detail=(
                    "The %s parameter reaches a database query that can be made to "
                    "pause. This is the strongest of the SQL injection signals: it "
                    "does not depend on error messages or on page differences. The "
                    "delay used was %d seconds, the shortest that survives normal "
                    "network jitter, and the test ran twice to rule out a slow page."
                    % (point.param, expected)
                ),
                recommendation=(
                    "Use parameterised queries for every query, and put a query "
                    "timeout in place so a slow query cannot hold a connection open."
                ),
                request=self.describe(point, (point.value or "") + payload),
                response="first attempt %.2fs, repeat %.2fs, baseline %.2fs"
                         % (response.elapsed, repeat.elapsed, base.elapsed),
                cwe="CWE-89",
            )
        return None

    # -- cross site scripting ---------------------------------------------
    def check_xss(self, point, base):
        marker = payloads.xss_marker(self.token + secrets.token_hex(2))
        probe = self.send(point, marker)
        if probe.error or marker not in probe.text:
            return None  # not reflected: no reflected XSS is possible here
        if "&lt;%s&gt;" % marker in probe.text:
            return None  # reflected, but the application encodes the angle brackets

        for payload, kind in payloads.xss_payloads(self.token + "x")[1:]:
            response = self.send(point, payload)
            if response.error:
                continue
            index = response.text.find(payload)
            if index < 0:
                continue
            where = context_at(response.text, index)
            broke_out = kind.startswith("attribute") and payload[:1] in ("'", '"')
            if where == "attribute" and not broke_out:
                severity, confidence = "medium", "likely"
                title = "HTML injection into an attribute (unescaped reflection)"
            else:
                severity, confidence = "high", "confirmed"
                title = "Reflected cross-site scripting (unescaped reflection)"
            return Finding(
                category="xss",
                title=title,
                severity=severity,
                confidence=confidence,
                url=point.url,
                param=point.param,
                method=point.method,
                evidence="Payload %r came back verbatim in %s context:\n%s"
                         % (payload, where, snippet(response.text, index)),
                detail=(
                    "The %s parameter is written into the page without encoding, in "
                    "%s context. The payload used here only adds an unknown element "
                    "name, so nothing executed during the test; the response was not "
                    "rendered in a browser. What is proven is that an attacker's "
                    "markup survives into the page, which is the precondition for "
                    "script execution. %s"
                    % (
                        point.param,
                        where,
                        "Confirm impact in a browser with the client's own content "
                        "security policy in place before writing it up as script "
                        "execution." if severity == "high" else
                        "Breaking out of the quoted attribute needs the payload shown "
                        "above; confirm in a browser before writing it up.",
                    )
                ),
                recommendation=(
                    "Encode output for the context it lands in (HTML entity encoding "
                    "for text, attribute encoding for attributes) and treat all input "
                    "as text. Add a content security policy as a second layer."
                ),
                request=self.describe(point, payload),
                response=snippet(response.text, index),
                cwe="CWE-79",
                extra={"context": where},
            )
        return None

    # -- open redirect -----------------------------------------------------
    def check_open_redirect(self, point, base):
        interesting = (
            payloads.param_named(point.param, payloads.REDIRECT_PARAM_WORDS)
            or payloads.url_like(point.value)
        )
        if not interesting:
            return None
        for payload in payloads.REDIRECT_PAYLOADS:
            response = self.send(point, payload)
            if response.error:
                continue
            location = response.location()
            if 300 <= response.status < 400 and payloads.CANARY_HOST in location:
                return Finding(
                    category="open-redirect",
                    title="Open redirect",
                    severity="medium",
                    confidence="confirmed",
                    url=point.url,
                    param=point.param,
                    method=point.method,
                    evidence="Payload %r produced HTTP %d with Location: %s"
                             % (payload, response.status, location),
                    detail=(
                        "The application sends the visitor to whatever address the %s "
                        "parameter contains, without checking it. Attackers use this "
                        "to make phishing links that start on the client's real domain. "
                        "The canary host used here is in the reserved .example domain, "
                        "so no third party received a request."
                        % point.param
                    ),
                    recommendation=(
                        "Redirect only to a server-side allowlist of known paths or "
                        "hosts. Never take a destination host from the request."
                    ),
                    request=self.describe(point, payload),
                    response="HTTP %d\nLocation: %s" % (response.status, location),
                    cwe="CWE-601",
                )
            lowered = response.text.lower()
            if payloads.CANARY_HOST in response.text and (
                    "http-equiv" in lowered or "window.location" in lowered
                    or "location.href" in lowered or "location.replace" in lowered):
                return Finding(
                    category="open-redirect",
                    title="Open redirect via client-side redirect",
                    severity="medium",
                    confidence="likely",
                    url=point.url,
                    param=point.param,
                    method=point.method,
                    evidence="Payload %r appears in a client-side redirect on the page:\n%s"
                             % (payload, snippet(response.text, response.text.find(payload))),
                    detail=(
                        "The %s parameter is placed into a JavaScript or meta-refresh "
                        "redirect without validation, so a crafted link can bounce the "
                        "visitor to another site." % point.param
                    ),
                    recommendation="Validate the destination against an allowlist before redirecting.",
                    request=self.describe(point, payload),
                    response=snippet(response.text, response.text.find(payload)),
                    cwe="CWE-601",
                )
        return None

    # -- SSRF --------------------------------------------------------------
    def check_ssrf(self, point, base):
        interesting = (
            payloads.param_named(point.param, payloads.SSRF_PARAM_WORDS)
            or payloads.url_like(point.value)
        )
        if not interesting:
            return None

        if self.callback_url:
            token = "tsx" + secrets.token_hex(4)
            target = "%s/%s" % (self.callback_url, token)
            response = self.send(point, target)
            if self.oob_log and os.path.exists(self.oob_log):
                try:
                    with open(self.oob_log, "r", errors="replace") as handle:
                        seen = token in handle.read()
                except OSError:
                    seen = False
                if seen:
                    return Finding(
                        category="ssrf",
                        title="Server-side request forgery (callback received)",
                        severity="high",
                        confidence="confirmed",
                        url=point.url,
                        param=point.param,
                        method=point.method,
                        evidence=(
                            "Payload %r and the token %s appeared in the callback log %s, "
                            "so the server made the request itself."
                            % (target, token, self.oob_log)
                        ),
                        detail=(
                            "The %s parameter is fetched by the server. A request from "
                            "the target reached a listener the assessor controls, which "
                            "is proof the parameter can be pointed at internal addresses."
                            % point.param
                        ),
                        recommendation=(
                            "Allowlist the hosts and schemes the server may fetch, "
                            "resolve and block private address ranges, and disable "
                            "unneeded URL schemes."
                        ),
                        request=self.describe(point, target),
                        response="HTTP %d, %d bytes" % (response.status, len(response.body)),
                        cwe="CWE-918",
                    )

        token = "tsx" + secrets.token_hex(3)
        payload = "http://%s/%s" % (payloads.CANARY_HOST, token)
        response = self.send(point, payload)
        if response.error:
            return None
        for regex, label in payloads.ERROR_SSRF_RE:
            match = regex.search(response.text)
            if not match or regex.search(base.text):
                continue
            return Finding(
                category="ssrf",
                title="Possible server-side request forgery",
                severity="medium",
                confidence="review",
                url=point.url,
                param=point.param,
                method=point.method,
                evidence="Payload %r produced: %s\n%s"
                         % (payload, label, snippet(response.text, match.start())),
                detail=(
                    "The %s parameter looks like a URL, and pointing it at a host that "
                    "does not exist made the server report an outbound connection "
                    "failure. That is a strong sign the server fetches the address "
                    "itself, but it is not proof: confirm with an out-of-band listener "
                    "using --callback-url and --oob-log before reporting it as "
                    "confirmed." % point.param
                ),
                recommendation=(
                    "Allowlist destinations, block private and link-local ranges, and "
                    "do not pass user-supplied URLs to an HTTP client unvalidated."
                ),
                request=self.describe(point, payload),
                response=snippet(response.text, match.start()),
                cwe="CWE-918",
            )
        return None

    # -- exposed files -----------------------------------------------------
    def check_exposed_files(self, base_url):
        root = base_url.rstrip("/")
        random_path = "/tsx-%s-not-a-page" % secrets.token_hex(4)
        soft = self.client.get(root + random_path)
        soft_text = soft.text if soft.status < 400 else ""
        checked = 0
        for path, severity, title, signature, meaning in payloads.EXPOSED_FILES:
            url = root + path
            response = self.client.get(url)
            checked += 1
            if response.error or response.status != 200 or not response.body:
                continue
            text = response.text
            if soft_text and similarity(text, soft_text) > 0.95:
                continue  # the site returns its normal page for anything: a soft 404
            match = re.search(signature, text, re.IGNORECASE | re.MULTILINE)
            if not match:
                continue
            self.findings.add(Finding(
                category="exposed-file",
                title=title,
                severity=severity,
                confidence="confirmed",
                url=url,
                method="GET",
                evidence="GET %s returned HTTP 200 and matched the file's own format:\n%s"
                         % (url, mask_secrets(raw_snippet(text, match.start()))),
                detail=meaning + (" The file was downloaded during the test, read and not "
                                  "kept; values in this report are masked."),
                recommendation=(
                    "Remove the file from the web root (or block it in the server "
                    "configuration), rotate any secret it contains, and add a "
                    "deployment check so it cannot come back."
                ),
                request="GET %s" % url,
                response=mask_secrets(raw_snippet(text, match.start())),
                cwe="CWE-538",
                extra={"path": path},
            ))
        self.log("exposed file checks: %d paths tried" % checked)

    # -- orchestration -----------------------------------------------------
    def run(self, points):
        for point in points:
            if self.max_points and self.tested_points >= self.max_points:
                self.log("point limit reached (%d)" % self.max_points)
                break
            self.tested_points += 1
            base = self.baseline(point)
            if base.error:
                self.log("skip %s: %s" % (point.label, base.error))
                continue
            sql_confirmed = False
            for check in (self.check_sql_error, self.check_sql_boolean, self.check_sql_time):
                if sql_confirmed:
                    break
                finding = check(point, base)
                if finding:
                    self.findings.add(finding)
                    sql_confirmed = True
                    self.log("SQLi at %s (%s)" % (point.label, finding.confidence))
            for check in (self.check_xss, self.check_open_redirect, self.check_ssrf):
                finding = check(point, base)
                if finding:
                    self.findings.add(finding)
                    self.log("%s at %s (%s)" % (finding.category, point.label, finding.confidence))
        return self.findings
