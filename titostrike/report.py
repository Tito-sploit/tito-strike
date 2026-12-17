"""Report rendering: one self-contained HTML page, Markdown and JSON.

The HTML has no external CSS, fonts or images, so it can be emailed as a single
attachment and still look the same. Colours match the Titosploit brand used in
the other tools.
"""

from __future__ import annotations

import html
import json

BRAND = {"blue": "#087CFF", "pink": "#FF2E9D", "black": "#050711"}

SEVERITY_COLOUR = {
    "critical": "#FF2E9D",
    "high": "#FF6B3D",
    "medium": "#FFC53D",
    "low": "#4FA3FF",
    "info": "#8A93A6",
}

CONFIDENCE_TEXT = {
    "confirmed": "Confirmed - the evidence in this report proves it.",
    "likely": "Likely - the evidence is strong but a browser or a human check should finish it.",
    "review": "Needs review - a signal was found, not a proof.",
}


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _finding_card(finding, index):
    colour = SEVERITY_COLOUR.get(finding["severity"], BRAND["blue"])
    extra = finding.get("extra") or {}
    context_note = ""
    if extra.get("context"):
        context_note = '<div class="meta">reflection context: <code>%s</code></div>' % esc(extra["context"])
    return """
<section class="finding" id="f%(index)d">
  <div class="fhead">
    <span class="sev" style="--c:%(colour)s">%(severity)s</span>
    <h3>%(title)s</h3>
    <span class="conf">%(confidence)s</span>
  </div>
  <div class="meta"><code>%(method)s %(url)s</code>%(param)s</div>
  %(context)s
  <dl>
    <dt>Evidence</dt><dd><pre>%(evidence)s</pre></dd>
    <dt>What it means</dt><dd>%(detail)s</dd>
    <dt>Fix</dt><dd>%(recommendation)s</dd>
    <dt>Reproduce</dt><dd><pre>%(request)s</pre></dd>
    <dt>Response</dt><dd><pre>%(response)s</pre></dd>
    %(cwe)s
  </dl>
</section>""" % {
        "index": index,
        "colour": colour,
        "severity": esc(finding["severity"].upper()),
        "title": esc(finding["title"]),
        "confidence": esc(finding["confidence_label"]),
        "method": esc(finding["method"]),
        "url": esc(finding["url"]),
        "param": (' <span class="pill">param: %s</span>' % esc(finding["parameter"]))
        if finding.get("parameter") else "",
        "context": context_note,
        "evidence": esc(finding["evidence"]),
        "detail": esc(finding["detail"]),
        "recommendation": esc(finding["recommendation"]),
        "request": esc(finding["request"]),
        "response": esc(finding["response"]),
        "cwe": "<dt>Reference</dt><dd><code>%s</code></dd>" % esc(finding["cwe"])
        if finding.get("cwe") else "",
    }


def render_html(report) -> str:
    summary = report["summary"]
    counts = summary["counts"]
    findings = summary["findings"]

    badges = "".join(
        '<div class="badge"><span class="dot" style="--c:%s"></span><b>%d</b> %s</div>'
        % (SEVERITY_COLOUR[severity], counts.get(severity, 0), severity)
        for severity in ("critical", "high", "medium", "low")
    )

    glance_rows = "".join(
        '<tr><td>%d</td><td><span class="sev" style="--c:%s">%s</span></td>'
        '<td><a href="#f%d" style="color:inherit">%s</a></td>'
        '<td><code>%s</code></td><td class="muted">%s</td></tr>'
        % (index + 1, SEVERITY_COLOUR.get(finding["severity"], BRAND["blue"]),
           esc(finding["severity"]), index + 1, esc(finding["title"]),
           esc(finding["url"]), esc(finding["confidence_label"]))
        for index, finding in enumerate(findings)
    )
    glance = ("<table><thead><tr><th>#</th><th>Severity</th><th>Finding</th><th>Where</th>"
              "<th>Confidence</th></tr></thead><tbody>%s</tbody></table>" % glance_rows
              if findings else
              '<p class="muted">Nothing found in this run. Check the scope and limits '
              'sections below before treating that as a clean result.</p>')

    cards = "".join(_finding_card(finding, index + 1) for index, finding in enumerate(findings))
    if not cards:
        cards = ('<section class="finding clean"><h3>No findings</h3>'
                 '<p>None of the checks in this tool found anything to report on the '
                 'pages and parameters it reached. Read the scope section: it lists '
                 'what was covered, what was skipped and why.</p></section>')

    page_rows = "".join(
        "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (esc(page["url"]), esc(page["status"]), esc(len(page["params"])),
           esc(page["title"] or "-"))
        for page in report["pages"]
    ) or '<tr><td colspan="4" class="muted">no pages crawled</td></tr>'

    point_rows = "".join(
        "<tr><td>%s</td><td><code>%s</code></td><td><code>%s</code></td></tr>"
        % (esc(point["method"]), esc(point["url"]), esc(point["parameter"]))
        for point in report["points_tested"]
    ) or '<tr><td colspan="3" class="muted">no injection points found</td></tr>'

    skipped_rows = "".join(
        "<tr><td><code>%s</code></td><td>%s</td></tr>" % (esc(url), esc(reason))
        for url, reason in report["skipped"][:80]
    ) or '<tr><td colspan="2" class="muted">nothing skipped</td></tr>'

    limits = "".join("<li>%s</li>" % esc(item) for item in report["limits"])

    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tito Strike report - %(target)s</title>
<style>
  :root {
    --blue: %(blue)s; --pink: %(pink)s; --bg: %(black)s;
    --panel: #0C1020; --panel-2: #11162B; --line: #1E2743;
    --text: #E8ECF7; --muted: #8A93A6;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text);
    font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; }
  .wrap { max-width: 1040px; margin: 0 auto; padding: 32px 24px 72px; }
  header { border-bottom: 1px solid var(--line); padding-bottom: 24px; margin-bottom: 28px; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700;
    letter-spacing: .08em; text-transform: uppercase; font-size: 12px; color: var(--muted); }
  .brand i { width: 10px; height: 10px; border-radius: 50%%;
    background: linear-gradient(135deg, var(--blue), var(--pink)); display: inline-block; }
  h1 { font-size: 30px; margin: 14px 0 4px; }
  h1 span { background: linear-gradient(90deg, var(--blue), var(--pink));
    -webkit-background-clip: text; background-clip: text; color: transparent; }
  h2 { font-size: 19px; margin: 40px 0 12px; }
  h3 { font-size: 16px; margin: 0; }
  .sub { color: var(--muted); font-size: 14px; }
  .scoreboard { display: flex; gap: 16px; flex-wrap: wrap; margin: 26px 0 8px; align-items: stretch; }
  .score { background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
    padding: 18px 26px; min-width: 190px; }
  .score .n { font-size: 46px; font-weight: 800; line-height: 1; }
  .score .g { color: var(--pink); font-weight: 700; font-size: 20px; }
  .badges { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  .badge { background: var(--panel); border: 1px solid var(--line); border-radius: 999px;
    padding: 8px 14px; font-size: 13px; color: var(--muted); }
  .badge b { color: var(--text); font-size: 15px; }
  .dot { width: 8px; height: 8px; border-radius: 50%%; background: var(--c);
    display: inline-block; margin-right: 8px; }
  .finding { background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
    padding: 20px 22px; margin: 16px 0; }
  .finding.clean { border-color: #1B3A2A; }
  .fhead { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }
  .sev { font-size: 11px; font-weight: 800; letter-spacing: .09em; color: var(--c);
    border: 1px solid var(--c); border-radius: 6px; padding: 3px 8px; }
  .conf { font-size: 12px; color: var(--muted); margin-left: auto; }
  .meta { font-size: 13px; color: var(--muted); margin: 6px 0; word-break: break-all; }
  .pill { background: var(--panel-2); border: 1px solid var(--line); border-radius: 6px;
    padding: 2px 8px; font-size: 12px; }
  dl { margin: 14px 0 0; }
  dt { font-size: 11px; letter-spacing: .05em; text-transform: uppercase;
    color: var(--muted); margin-top: 14px; }
  dd { margin: 6px 0 0; }
  pre { background: var(--panel-2); border: 1px solid var(--line); border-radius: 10px;
    padding: 12px; overflow-x: auto; font-size: 12.5px; margin: 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: pre-wrap; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
  table { width: 100%%; border-collapse: collapse; font-size: 13.5px; margin-top: 8px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line);
    vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase;
    letter-spacing: .06em; }
  .muted { color: var(--muted); }
  .note { background: var(--panel-2); border: 1px solid var(--line); border-left: 3px solid var(--blue);
    border-radius: 10px; padding: 14px 16px; margin: 16px 0; font-size: 14px; }
  footer { margin-top: 48px; border-top: 1px solid var(--line); padding-top: 18px;
    font-size: 12.5px; color: var(--muted); }
  ul { padding-left: 20px; }
  li { margin: 4px 0; }
</style>
</head>
<body>
<div class="wrap">
<header>
  <div class="brand"><i></i> Titosploit &middot; Tito Strike</div>
  <h1>Web application assessment: <span>%(target)s</span></h1>
  <div class="sub">%(client)s Generated %(generated)s &middot; Tito Strike %(version)s</div>
</header>

<div class="scoreboard">
  <div class="score">
    <div class="sub">Security score</div>
    <div class="n">%(score)d<span class="sub">/100</span></div>
    <div class="g">Grade %(grade)s</div>
  </div>
  <div class="badges">%(badges)s</div>
</div>

<div class="note">
  <strong>What this run covered:</strong> %(pages)d pages crawled,
  %(points)d parameters tested, %(requests)d HTTP requests in %(duration)s.
  Every request was a GET or a form POST of benign test strings. Nothing was
  exploited, no data was read out, and nothing on the target was written,
  deleted or changed.
</div>

<h2>Findings at a glance</h2>
%(glance)s

<h2>Findings (%(total)d)</h2>
%(cards)s

<h2>How to read a finding</h2>
<ul>
  <li><strong>Confirmed</strong> - the evidence in this report proves it.</li>
  <li><strong>Likely</strong> - the evidence is strong but a browser or a human check should finish it.</li>
  <li><strong>Needs review</strong> - a signal was found, not a proof.</li>
</ul>

<h2>Pages crawled</h2>
<table><thead><tr><th>URL</th><th>Status</th><th>Params</th><th>Title</th></tr></thead>
<tbody>%(page_rows)s</tbody></table>

<h2>Parameters tested</h2>
<table><thead><tr><th>Method</th><th>URL</th><th>Parameter</th></tr></thead>
<tbody>%(point_rows)s</tbody></table>

<h2>Skipped, and why</h2>
<table><thead><tr><th>URL</th><th>Reason</th></tr></thead>
<tbody>%(skipped_rows)s</tbody></table>

<h2>Limits of this assessment</h2>
<ul>%(limits)s</ul>

<footer>
  <p><strong>Authorisation.</strong> %(authorization)s</p>
  <p>Tito Strike performs read-only detection. It sends benign test strings and
  compares responses; it does not extract data, run commands, or write, delete or
  change anything on the target. Findings marked "likely" or "needs review" need
  manual confirmation before they go into a client deliverable.</p>
</footer>
</div>
</body>
</html>
""" % {
        "blue": BRAND["blue"], "pink": BRAND["pink"], "black": BRAND["black"],
        "target": esc(report["target"]),
        "client": ("for %s &middot; " % esc(report["client"])) if report.get("client") else "",
        "generated": esc(report["generated_at"]),
        "version": esc(report["version"]),
        "score": summary["score"],
        "grade": esc(summary["grade"]),
        "badges": badges,
        "pages": report["scope"]["pages"],
        "points": report["scope"]["points"],
        "requests": report["scope"]["requests"],
        "duration": esc(report["scope"]["duration"]),
        "cards": cards,
        "glance": glance,
        "total": len(findings),
        "page_rows": page_rows,
        "point_rows": point_rows,
        "skipped_rows": skipped_rows,
        "limits": limits,
        "authorization": esc(report["authorization"]),
    }


def render_markdown(report) -> str:
    summary = report["summary"]
    counts = summary["counts"]
    lines = []
    lines.append("# Tito Strike report - %s" % report["target"])
    lines.append("")
    if report.get("client"):
        lines.append("Client: **%s**" % report["client"])
    lines.append("Generated: %s · Tito Strike %s" % (report["generated_at"], report["version"]))
    lines.append("")
    lines.append("**Score: %d/100 (grade %s)**" % (summary["score"], summary["grade"]))
    lines.append("")
    lines.append("| Critical | High | Medium | Low |")
    lines.append("| --- | --- | --- | --- |")
    lines.append("| %d | %d | %d | %d |" % (
        counts.get("critical", 0), counts.get("high", 0),
        counts.get("medium", 0), counts.get("low", 0)))
    lines.append("")
    lines.append("Covered: %d pages, %d parameters, %d requests, %s." % (
        report["scope"]["pages"], report["scope"]["points"],
        report["scope"]["requests"], report["scope"]["duration"]))
    lines.append("")
    if not summary["findings"]:
        lines.append("No findings on the pages and parameters reached by this run. "
                     "See the limits section before reading that as a clean bill of health.")
        lines.append("")
    for index, finding in enumerate(summary["findings"], 1):
        lines.append("## %d. [%s] %s" % (index, finding["severity"].upper(), finding["title"]))
        lines.append("")
        lines.append("- **Where**: `%s %s`%s" % (
            finding["method"], finding["url"],
            (" parameter `%s`" % finding["parameter"]) if finding.get("parameter") else ""))
        lines.append("- **Confidence**: %s" % finding["confidence_label"])
        if finding.get("cwe"):
            lines.append("- **Reference**: %s" % finding["cwe"])
        lines.append("")
        lines.append("**Evidence**")
        lines.append("")
        lines.append("```")
        lines.append(finding["evidence"])
        lines.append("```")
        lines.append("")
        lines.append("**What it means**: %s" % finding["detail"])
        lines.append("")
        lines.append("**Fix**: %s" % finding["recommendation"])
        lines.append("")
        lines.append("**Reproduce**")
        lines.append("")
        lines.append("```")
        lines.append(finding["request"])
        lines.append("```")
        lines.append("")
    lines.append("## Limits of this assessment")
    lines.append("")
    for item in report["limits"]:
        lines.append("- %s" % item)
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(report["authorization"])
    lines.append("")
    return "\n".join(lines)


def render_json(report) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)
