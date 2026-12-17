"""Tests for Tito Strike.

The integration tests start examples/vulnerable_app.py on a loopback port and
scan it for real. The fixture is broken in exactly seven known ways, so a scan
that finds six findings and nothing invented is a meaningful result.

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from titostrike import analysis, crawl, payloads, safety  # noqa: E402
from titostrike import cli, report  # noqa: E402
from titostrike.checks import Scanner, context_at, similarity  # noqa: E402
from titostrike.http import Client, Response, params_of, with_param  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"))
import vulnerable_app  # noqa: E402


class TestTarget(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(safety.normalize_target("example.com")[0], "https")
        self.assertEqual(safety.normalize_target("http://a.example:8080/x/")[3], "http://a.example:8080/x")
        with self.assertRaises(safety.OutOfScope):
            safety.normalize_target("ftp://example.com")

    def test_scope(self):
        scope = safety.Scope("https://client.example/app")
        self.assertTrue(scope.contains("https://client.example/app/page?id=1"))
        self.assertFalse(scope.contains("https://other.example/app"))
        self.assertFalse(scope.contains("https://client.example/outside"))
        self.assertFalse(scope.contains("http://client.example/app"))
        with self.assertRaises(safety.OutOfScope):
            scope.check("https://evil.example/")

    def test_private_host(self):
        self.assertTrue(safety.is_private_host("127.0.0.1"))
        self.assertTrue(safety.is_private_host("localhost"))
        self.assertTrue(safety.is_private_host("10.1.2.3"))
        self.assertFalse(safety.is_private_host("93.184.216.34"))

    def test_destructive_and_extensions(self):
        self.assertTrue(safety.looks_destructive("/account/delete?id=1"))
        self.assertTrue(safety.looks_destructive("/logout"))
        self.assertFalse(safety.looks_destructive("/search?q=1"))
        self.assertFalse(safety.crawlable_url("/files/report.pdf"))
        self.assertTrue(safety.crawlable_url("/index.php"))


class TestAuthorisation(unittest.TestCase):
    def test_refuses_without_flag(self):
        self.assertEqual(cli.main(["http://127.0.0.1:1"]), 2)

    def test_refuses_private_without_allow(self):
        code = cli.main(["http://127.0.0.1:1", "--authorized"])
        self.assertEqual(code, 2)


class TestCrawl(unittest.TestCase):
    def test_form_skips_credentials_and_destructive_forms(self):
        form = {"action": "/login", "method": "post", "inputs": [
            {"name": "user", "type": "text", "value": ""},
            {"name": "password", "type": "password", "value": ""},
            {"name": "csrf_token", "type": "hidden", "value": "x"},
        ]}
        self.assertEqual(crawl.form_points(form, "http://a.example/", allow_post=False), [])
        points = crawl.form_points(form, "http://a.example/", allow_post=True)
        self.assertEqual([p.param for p in points], ["user"])

        destructive = {"action": "/account/delete", "method": "post",
                       "inputs": [{"name": "id", "type": "text", "value": "1"}]}
        self.assertEqual(crawl.form_points(destructive, "http://a.example/", allow_post=True), [])

    def test_robots(self):
        rules = crawl.parse_robots("User-agent: *\nDisallow: /admin\nDisallow: /tmp\n")
        self.assertFalse(crawl.allowed_by_robots("/admin/x", rules))
        self.assertTrue(crawl.allowed_by_robots("/shop", rules))

    def test_parser(self):
        parser = crawl.PageParser()
        parser.feed('<title>A page</title><a href="/x?id=1">x</a>'
                    '<form action="/s" method="get"><input name="q"></form>')
        self.assertEqual(parser.title.strip(), "A page")
        self.assertEqual(parser.links, ["/x?id=1"])
        self.assertEqual(parser.forms[0]["inputs"][0]["name"], "q")


class TestHttpHelpers(unittest.TestCase):
    def test_with_param(self):
        self.assertEqual(with_param("https://a.example/x?id=1&b=2", "id", "'"),
                         "https://a.example/x?id=%27&b=2")
        self.assertEqual(with_param("https://a.example/x", "q", "1"), "https://a.example/x?q=1")
        self.assertEqual(params_of("https://a.example/x?id=1&b=2"), [("id", "1"), ("b", "2")])

    def test_no_write_methods(self):
        for name in ("put", "delete", "patch", "request_delete"):
            self.assertFalse(hasattr(Client, name), "client must not expose %s" % name)


class TestSafetyRuntime(unittest.TestCase):
    def test_rate_limiter_spaces_requests(self):
        limiter = safety.RateLimiter(delay=0.05)
        started = time.monotonic()
        for _ in range(4):
            limiter.wait()
        self.assertGreaterEqual(time.monotonic() - started, 0.14)

    def test_budget(self):
        budget = safety.Budget(max_requests=2)
        budget.spend()
        budget.spend()
        with self.assertRaises(safety.BudgetExhausted):
            budget.spend()

    def test_kill_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            path = handle.name
        os.unlink(path)
        budget = safety.Budget(max_requests=10, kill_file=path)
        budget.spend()
        with open(path, "w") as handle:
            handle.write("stop")
        try:
            with self.assertRaises(safety.Stopped):
                budget.spend()
        finally:
            os.unlink(path)


class FakeClient:
    """Stands in for the HTTP client when a test needs a specific timing."""

    def __init__(self, body="<html><body>ok</body></html>", slow_when=""):
        self.body = body
        self.slow_when = slow_when
        self.calls = 0

    def get(self, url, data=None):
        self.calls += 1
        slow = self.slow_when and self.slow_when in url
        return Response(url=url, status=200, headers={"content-type": "text/html"},
                        body=self.body.encode(), elapsed=3.2 if slow else 0.05)

    def post(self, url, data):
        return self.get(url)


class TestTimeBased(unittest.TestCase):
    def test_delay_confirms_sqli(self):
        client = FakeClient(slow_when="SLEEP")
        scanner = Scanner(client)
        point = crawl.Point(kind="query", url="http://a.example/x?id=1", method="GET",
                            param="id", value="1", params=[("id", "1")])
        base = client.get("http://a.example/x?id=1")
        finding = scanner.check_sql_time(point, base)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.confidence, "confirmed")

    def test_no_finding_when_fast(self):
        client = FakeClient()
        scanner = Scanner(client)
        point = crawl.Point(kind="query", url="http://a.example/x?id=1", method="GET",
                            param="id", value="1", params=[("id", "1")])
        base = client.get("http://a.example/x?id=1")
        self.assertIsNone(scanner.check_sql_time(point, base))

    def test_time_based_off(self):
        client = FakeClient(slow_when="SLEEP")
        scanner = Scanner(client, time_based=False)
        point = crawl.Point(kind="query", url="http://a.example/x?id=1", method="GET",
                            param="id", value="1", params=[("id", "1")])
        base = client.get("http://a.example/x?id=1")
        self.assertIsNone(scanner.check_sql_time(point, base))


class CallbackClient(FakeClient):
    """Writes every URL it is asked for into a file, like a listener's access log."""

    def __init__(self, log_path):
        FakeClient.__init__(self)
        self.log_path = log_path

    def get(self, url, data=None):
        with open(self.log_path, "a", encoding="utf-8") as handle:
            handle.write("GET %s\n" % url)
        return FakeClient.get(self, url, data)


class TestCallback(unittest.TestCase):
    def test_callback_confirms_ssrf(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            path = handle.name
        try:
            client = CallbackClient(path)
            scanner = Scanner(client, callback_url="https://listener.example",
                              oob_log=path)
            point = crawl.Point(kind="query", url="http://a.example/f?url=x",
                                method="GET", param="url", value="x", params=[("url", "x")])
            base = client.get("http://a.example/f?url=x")
            finding = scanner.check_ssrf(point, base)
            self.assertIsNotNone(finding)
            self.assertEqual(finding.confidence, "confirmed")
            self.assertEqual(finding.severity, "high")
        finally:
            os.unlink(path)


class TestPayloadSafety(unittest.TestCase):
    """The payload sets must stay non-destructive by construction."""

    FORBIDDEN = ("union", "drop", "insert", "update ", "delete", "outfile",
                 "load_file", "xp_cmdshell", "exec", ";", "--+", "waitfor",
                 "benchmark", "information_schema", "sleep(60)")

    def test_payloads_are_read_only(self):
        values = list(payloads.SQL_ERROR_PAYLOADS)
        values += [item for pair in payloads.SQL_BOOLEAN_PAIRS for item in pair]
        values += [template for template, _ in payloads.SQL_TIME_PAYLOADS]
        values += payloads.REDIRECT_PAYLOADS
        values += [item for item, _ in payloads.xss_payloads("abc")]
        for value in values:
            low = value.lower()
            for word in self.FORBIDDEN:
                self.assertNotIn(word, low, "payload %r contains %r" % (value, word))

    def test_sleep_is_short(self):
        self.assertLessEqual(payloads.SQL_TIME_SECONDS, 3)


class TestHelpers(unittest.TestCase):
    def test_similarity(self):
        self.assertGreater(similarity("a b c", "a b c"), 0.99)
        self.assertLess(similarity("a b c", "x y z"), 0.5)

    def test_context_at(self):
        self.assertEqual(context_at("<p>abc</p>", 4), "text")
        self.assertEqual(context_at('<input value="abc">', 15), "attribute")
        self.assertEqual(context_at('<script>var a="abc"</script>', 18), "script")
        self.assertEqual(context_at("<!-- abc -->", 6), "comment")

    def test_score(self):
        findings = analysis.Findings()
        self.assertEqual(findings.score(), 100)
        self.assertEqual(findings.grade(), "A")
        findings.add(analysis.Finding("x", "t", "critical", "confirmed", "http://a/", "p"))
        findings.add(analysis.Finding("x", "t", "high", "confirmed", "http://a/", "q"))
        self.assertEqual(findings.score(), 60)
        self.assertEqual(findings.grade(), "C")

    def test_duplicate_keeps_strongest(self):
        findings = analysis.Findings()
        findings.add(analysis.Finding("xss", "t", "medium", "likely", "http://a/p?q=1", "q"))
        findings.add(analysis.Finding("xss", "t", "high", "confirmed", "http://a/p?q=2", "q"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings.items[0].severity, "high")


class LiveScan(unittest.TestCase):
    """Scans the deliberately vulnerable fixture app end to end."""

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), vulnerable_app.Handler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.tmp = tempfile.mkdtemp()
        started = time.monotonic()
        cls.code = cli.main([
            cls.base, "--authorized", "--allow-private", "--out", cls.tmp,
            "--delay", "0", "--no-time-based", "--max-pages", "12", "--formats", "json",
            "--name", "scan", "--quiet",
        ])
        cls.elapsed = time.monotonic() - started
        with open(os.path.join(cls.tmp, "scan.json"), encoding="utf-8") as handle:
            cls.doc = json.load(handle)
        cls.findings = cls.doc["summary"]["findings"]
        cls.by_category = {}
        for finding in cls.findings:
            cls.by_category.setdefault(finding["category"], []).append(finding)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_exit_code(self):
        self.assertEqual(self.code, 0)

    def test_found_sql_injection_error_based(self):
        urls = [f["url"] for f in self.by_category.get("sql-injection", [])]
        self.assertTrue(any("/product" in url for url in urls), urls)

    def test_found_sql_injection_boolean(self):
        titles = [f["title"] for f in self.by_category.get("sql-injection", [])]
        self.assertTrue(any("boolean" in title for title in titles), titles)

    def test_found_xss(self):
        xss = self.by_category.get("xss", [])
        self.assertTrue(any(f["url"].endswith("/search") or "/search?" in f["url"] for f in xss))
        self.assertFalse(any("/safe" in f["url"] for f in xss), "escaped page must not be flagged")

    def test_found_open_redirect(self):
        redirects = self.by_category.get("open-redirect", [])
        self.assertEqual(len(redirects), 1)
        self.assertIn("tito-strike-canary.example", redirects[0]["response"])

    def test_found_exposed_file(self):
        exposed = self.by_category.get("exposed-file", [])
        self.assertEqual(len(exposed), 1)
        self.assertTrue(exposed[0]["url"].endswith("/.env"))
        self.assertEqual(exposed[0]["severity"], "critical")

    def test_soft_404_not_reported(self):
        urls = [f["url"] for f in self.by_category.get("exposed-file", [])]
        self.assertFalse(any("/.git/HEAD" in url for url in urls), urls)

    def test_found_ssrf_signal(self):
        ssrf = self.by_category.get("ssrf", [])
        self.assertEqual(len(ssrf), 1, "the /fetch endpoint should produce one SSRF signal")
        self.assertEqual(ssrf[0]["confidence"], "review")

    def test_no_invented_findings(self):
        self.assertEqual(len(self.findings), 6, [f["title"] for f in self.findings])

    def test_scope_numbers(self):
        self.assertGreaterEqual(self.doc["scope"]["pages"], 6)
        self.assertGreater(self.doc["scope"]["requests"], 20)
        self.assertEqual(self.doc["scope"]["points"], len(self.doc["points_tested"]))
        self.assertGreaterEqual(self.doc["scope"]["post_forms_skipped"], 1)

    def test_report_content(self):
        html = report.render_html(self.doc)
        self.assertIn("Tito Strike report", html.replace("Web application assessment", "Tito Strike report"))
        self.assertIn("Authorisation", html)
        self.assertIn("Score", html.replace("Security score", "Score"))
        markdown = report.render_markdown(self.doc)
        self.assertIn("# Tito Strike report", markdown)
        self.assertIn("## Limits of this assessment", markdown)


class PostScan(unittest.TestCase):
    """POST search forms are only tested when --allow-post is passed."""

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), vulnerable_app.Handler)
        cls.base = "http://127.0.0.1:%d" % cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.tmp = tempfile.mkdtemp()
        cli.main([cls.base, "--authorized", "--allow-private", "--allow-post",
                  "--out", cls.tmp, "--delay", "0", "--no-time-based", "--max-pages", "4",
                  "--formats", "json", "--name", "post", "--quiet"])
        with open(os.path.join(cls.tmp, "post.json"), encoding="utf-8") as handle:
            cls.doc = json.load(handle)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_post_form_tested(self):
        methods = {f["method"] for f in self.doc["summary"]["findings"]}
        self.assertIn("POST", methods, [f["method"] + " " + f["title"] for f in self.doc["summary"]["findings"]])

    def test_destructive_form_still_skipped(self):
        urls = [f["url"] for f in self.doc["summary"]["findings"]]
        self.assertFalse(any("account/delete" in url for url in urls), urls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
