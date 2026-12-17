"""Command line entry point: argument parsing, the run, and the report files."""

from __future__ import annotations

import argparse
import datetime
import os
import sys
import time

from . import __version__, crawl, report, safety
from .checks import Scanner
from .http import Client

LIMITS = [
    "Only the target's own host and port were touched. Subdomains, APIs on other "
    "hosts and anything outside the crawled path were left alone.",
    "Every request was a GET or a form POST carrying benign test strings. The tool "
    "has no code path that writes, deletes or changes data, and it never sends "
    "UNION, stacked queries, file reads, shell commands or long sleeps.",
    "Detection is differential: a finding rests on a response that changed in a way "
    "only the vulnerable behaviour explains. Where that is not possible the finding "
    "says so and is marked Likely or Needs review.",
    "No data was extracted. A confirmed SQL injection shows that the query can be "
    "influenced, not how much data sits behind it.",
    "Cross-site scripting is tested by reflection only. Stored and DOM-based XSS, and "
    "script execution inside a browser, are out of scope for this run.",
    "SSRF is confirmed only when an out-of-band callback is received. Without one, a "
    "failed outbound connection from the server is reported as Needs review.",
    "Time-based SQL injection is best effort: it is skipped on slow pages and on "
    "targets that answer in over two seconds.",
    "The crawler is bounded by page, depth and request limits, honours robots.txt "
    "unless told not to, and skips anything that looks state-changing.",
    "An authenticated area is only covered if session headers or cookies were "
    "supplied for this run.",
    "This is automated detection, not a penetration test. Anything marked Likely or "
    "Needs review should be confirmed by hand before it goes in a client report.",
]


def build_parser():
    parser = argparse.ArgumentParser(
        prog="tito_strike.py",
        description="Tito Strike - authorised web application vulnerability scanner. "
                    "Crawls a site you are authorised to test and checks every page and "
                    "parameter for SQL injection, XSS, SSRF, open redirect and exposed files.",
        epilog="Authorised use only: pass --authorized to confirm you own the target or "
               "have written permission to test it.",
    )
    parser.add_argument("target", help="target URL or host, e.g. https://client.example")
    parser.add_argument("--authorized", action="store_true",
                        help="required: confirm you own the target or have written permission")
    parser.add_argument("--client", default="", help="client name printed on the report")
    parser.add_argument("--out", default="reports", help="output folder (default: reports)")
    parser.add_argument("--formats", default="html,md,json",
                        help="comma separated: html, md, json (default: all three)")
    parser.add_argument("--name", default="", help="base name for the report files")
    parser.add_argument("--header", action="append", default=[], metavar="'Name: value'",
                        help="extra request header, repeatable (e.g. an auth token)")
    parser.add_argument("--cookie", default="", help="cookie header value for authenticated runs")
    parser.add_argument("--max-pages", type=int, default=150, help="pages to crawl (default 150)")
    parser.add_argument("--max-depth", type=int, default=3, help="crawl depth (default 3)")
    parser.add_argument("--max-points", type=int, default=0,
                        help="stop after this many parameters (default: no limit)")
    parser.add_argument("--max-requests", type=int, default=3000,
                        help="hard request budget for the whole run (default 3000)")
    parser.add_argument("--max-seconds", type=float, default=1800,
                        help="hard wall clock limit in seconds (default 1800)")
    parser.add_argument("--delay", type=float, default=0.4,
                        help="seconds between requests (default 0.4)")
    parser.add_argument("--rate", type=float, default=0,
                        help="optional requests-per-second cap, e.g. 2")
    parser.add_argument("--timeout", type=float, default=10, help="per-request timeout (default 10s)")
    parser.add_argument("--insecure", action="store_true",
                        help="do not verify TLS certificates (broken client certs)")
    parser.add_argument("--allow-private", action="store_true",
                        help="allow a target on a private or loopback address (staging boxes)")
    parser.add_argument("--allow-post", action="store_true",
                        help="also test POST search forms (destructive-looking forms stay skipped)")
    parser.add_argument("--ignore-robots", action="store_true", help="do not honour robots.txt")
    parser.add_argument("--no-time-based", action="store_true",
                        help="skip time-based SQL injection (fewer, slower requests)")
    parser.add_argument("--callback-url", default="",
                        help="URL of a listener you control, used to confirm SSRF")
    parser.add_argument("--oob-log", default="",
                        help="file holding your listener's access log, checked for SSRF callbacks")
    parser.add_argument("--kill-file", default="",
                        help="if this file appears, the run stops at the next request")
    parser.add_argument("--quiet", action="store_true", help="print only the report paths")
    parser.add_argument("--version", action="version", version="Tito Strike %s" % __version__)
    return parser


def _headers(args):
    headers = {}
    for raw in args.header:
        if ":" not in raw:
            raise safety.StrikeError("--header needs 'Name: value', got %r" % raw)
        name, value = raw.split(":", 1)
        headers[name.strip()] = value.strip()
    if args.cookie:
        headers["Cookie"] = args.cookie
    return headers


def _duration(seconds):
    seconds = int(seconds)
    if seconds < 60:
        return "%ds" % seconds
    return "%dm %02ds" % (seconds // 60, seconds % 60)


def _report_dict(args, scope, result, findings, client, scanner, duration, stopped):
    now = datetime.datetime.now().astimezone().strftime("%d %B %Y, %H:%M %Z")
    counts = findings.counts()
    points = []
    for point in result.points[:400]:
        points.append({"method": point.method, "url": point.url, "parameter": point.param})
    limits = list(LIMITS)
    if not args.allow_post:
        limits.insert(0, "POST forms were not tested (pass --allow-post to include search "
                         "forms); %d POST form(s) were seen and skipped." % result.post_forms_skipped)
    if stopped:
        limits.insert(0, "The run stopped early: %s. Everything above was still proven "
                         "before the stop." % stopped)
    authorization = (
        "This assessment of %s was run on %s by Tito Strike, on the instruction of the "
        "operator, who confirmed with --authorized that the target is owned by the "
        "client or covered by written permission to test it."
        % (scope.base_url, now)
    )
    return {
        "tool": "Tito Strike",
        "version": __version__,
        "target": scope.base_url,
        "client": args.client,
        "generated_at": now,
        "authorization": authorization,
        "summary": {
            "score": findings.score(),
            "grade": findings.grade(),
            "counts": counts,
            "findings": [finding.as_dict() for finding in findings.sorted()],
        },
        "scope": {
            "pages": len(result.pages),
            "points": scanner.tested_points,
            "points_found": len(result.points),
            "requests": client.requests_made,
            "duration": _duration(duration),
            "post_forms_skipped": result.post_forms_skipped,
            "robots": bool(result.robots_rules),
            "authenticated": bool(args.header or args.cookie),
        },
        "pages": result.pages,
        "points_tested": points,
        "skipped": result.skipped,
        "limits": limits,
    }


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    def log(message):
        if not args.quiet:
            sys.stderr.write("[tito-strike] %s\n" % message)
            sys.stderr.flush()

    try:
        safety.require_authorization(args.authorized, args.target)
        scope = safety.Scope(args.target)
        if not args.allow_private and safety.is_private_host(scope.host):
            raise safety.OutOfScope(
                "%s resolves to a private or loopback address; pass --allow-private to "
                "test a staging box on purpose" % scope.host
            )
    except safety.StrikeError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2

    limiter = safety.RateLimiter(delay=args.delay, per_second=args.rate)
    budget = safety.Budget(max_requests=args.max_requests, max_seconds=args.max_seconds,
                           kill_file=args.kill_file)
    client = Client(scope, limiter, budget, timeout=args.timeout,
                    verify_tls=not args.insecure, extra_headers=_headers(args), logger=log)
    scanner = Scanner(client, logger=log, callback_url=args.callback_url,
                      oob_log=args.oob_log, time_based=not args.no_time_based,
                      max_points=args.max_points or None)

    log("target %s" % scope.base_url)
    log("authorisation confirmed; delay %.2fs between requests, budget %d requests / %.0fs"
        % (args.delay, args.max_requests, args.max_seconds))
    started = time.monotonic()
    stopped = ""
    result = crawl.CrawlResult()
    try:
        result = crawl.crawl(client, scope, scope.base_url + "/",
                             max_pages=args.max_pages, max_depth=args.max_depth,
                             respect_robots=not args.ignore_robots,
                             allow_post=args.allow_post, logger=log)
        log("crawled %d pages, found %d parameters and %d POST form(s) left alone"
            % (len(result.pages), len(result.points), result.post_forms_skipped))
        scanner.check_exposed_files(scope.base_url)
        scanner.run(result.points)
    except (safety.Stopped, safety.BudgetExhausted) as exc:
        stopped = str(exc)
        log(stopped)
    except KeyboardInterrupt:
        stopped = "interrupted by the operator"
        log(stopped)
    except safety.StrikeError as exc:
        stopped = str(exc)
        log(stopped)

    findings = scanner.findings
    duration = time.monotonic() - started
    document = _report_dict(args, scope, result, findings, client, scanner, duration, stopped)

    os.makedirs(args.out, exist_ok=True)
    base_name = args.name or "tito-strike-%s" % scope.host.replace(".", "-")
    formats = [item.strip().lower() for item in args.formats.split(",") if item.strip()]
    written = []
    if "html" in formats:
        path = os.path.join(args.out, base_name + ".html")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(report.render_html(document))
        written.append(path)
    if "md" in formats:
        path = os.path.join(args.out, base_name + ".md")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(report.render_markdown(document))
        written.append(path)
    if "json" in formats:
        path = os.path.join(args.out, base_name + ".json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(report.render_json(document))
        written.append(path)

    counts = document["summary"]["counts"]
    if not args.quiet:
        sys.stderr.write(
            "\nTito Strike finished in %s: %d requests, %d parameters, score %d/100 (grade %s)\n"
            % (_duration(duration), client.requests_made, scanner.tested_points,
               document["summary"]["score"], document["summary"]["grade"]))
        sys.stderr.write("  critical %d, high %d, medium %d, low %d\n"
                         % (counts.get("critical", 0), counts.get("high", 0),
                            counts.get("medium", 0), counts.get("low", 0)))
    for path in written:
        print(path)
    return 0
