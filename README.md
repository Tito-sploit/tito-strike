# Tito Strike

Authorised web application scanning: give it a domain it is allowed to test,
and it crawls the site, tests every page and parameter for SQL injection, cross
site scripting, server-side request forgery, open redirect and exposed files,
and writes a client-ready report where every finding comes with the evidence
that proves it.

Built by [Titosploit](https://github.com/Tito-sploit) for website security
assessments. Python standard library only: no dependencies, no install step,
no root.

---

## Authorized use only

**Point this tool only at a site you own or have written permission to test.**

Scanning a system you do not control is illegal in most countries. Tito Strike
refuses to start without `--authorized`, and every report it writes carries an
authorisation statement naming the target and the time of the run. That flag is
your confirmation, not a legal shield: keep the written permission on file.

The tool is built so that a mistake stays cheap:

- every request is a `GET` or a form `POST` carrying a benign test string. There
  is no code path in the tool that sends `PUT`, `PATCH` or `DELETE`, and none
  that runs a command, reads a file through the target, or writes to it;
- payloads are quote breakers, boolean conditions and one short `SLEEP`. No
  `UNION` extraction, no stacked queries, no `DROP`, no shell, no file read, no
  sleep longer than three seconds;
- links and forms that look state changing (logout, delete, checkout,
  unsubscribe, reset and similar) are never crawled and never submitted;
- one host at a time, with a delay between requests, a request budget and a wall
  clock limit, and a kill file that stops the run on the next request.

## What it checks

| Check | How a finding is proven | Reported as |
| --- | --- | --- |
| SQL injection, error based | a quote in the parameter makes the database return its own error text, and the same text was not there before | Confirmed, critical |
| SQL injection, boolean | a true condition returns a page like the untouched one, a false condition returns a different one | Confirmed, critical |
| SQL injection, time based | the response pauses for the `SLEEP` we asked for, twice, and the untouched request does not | Confirmed, critical |
| Reflected XSS | a payload with an unknown element name comes back verbatim, unescaped, in text or script context | Confirmed, high (medium in an attribute) |
| Open redirect | the parameter's value comes back as the `Location` of a 3xx, pointing at a canary host in the reserved `.example` domain | Confirmed, medium |
| SSRF | the server reports an outbound failure for a host that does not exist, or your own listener logs the callback token | Needs review (medium), or Confirmed (high) with `--callback-url` |
| Exposed files | the path answers 200 and the body matches that file's real format, not a soft 404 page | Confirmed, critical to low |

Every finding in the report carries the request that produced it, the response
snippet that proves it, a plain language explanation and a fix.

## Quick start

```bash
git clone https://github.com/Tito-sploit/tito-strike.git
cd tito-strike

# scan a site you are authorised to test
python3 tito_strike.py https://client-domain.com --authorized

# name the client, choose where the report goes
python3 tito_strike.py https://client-domain.com --authorized \
  --client "Acme Ltd" --out reports/acme

# slower and gentler, with a two hour cap
python3 tito_strike.py https://client-domain.com --authorized \
  --delay 1 --rate 1 --max-seconds 7200

# confirm SSRF with a listener you control
python3 tito_strike.py https://client-domain.com --authorized \
  --callback-url https://abc123.oast.example --oob-log /var/log/nginx/access.log
```

Python 3.8 or newer. Nothing else to install.

Want to see the output without touching a real site?

```bash
python3 examples/vulnerable_app.py                     # localhost only
python3 tito_strike.py http://127.0.0.1:8000 --authorized --allow-private
```

`examples/vulnerable_app.py` is a deliberately broken toy shop with one known
flaw of each kind. A scan of it produces the report committed at
[`examples/sample-report.html`](examples/sample-report.html).

## Options

```
target                 URL or host, e.g. https://client-domain.com
--authorized           required: you own the target or have written permission
--client NAME          client name printed on the report
--out DIR              output folder (default: reports)
--formats LIST         html, md, json (default: all three)
--name NAME            base name for the report files
--header 'Name: value' extra request header, repeatable (auth tokens)
--cookie VALUE         cookie header, for an authenticated run
--max-pages N          pages to crawl (default 150)
--max-depth N          crawl depth (default 3)
--max-points N         stop after N parameters (default: no limit)
--max-requests N       hard request budget (default 3000)
--max-seconds N        hard wall clock limit (default 1800)
--delay SECONDS        pause between requests (default 0.4)
--rate N               optional requests per second cap
--timeout SECONDS      per request timeout (default 10)
--insecure             do not verify TLS certificates
--allow-private        allow a loopback or private target (staging boxes)
--allow-post           also test POST search forms
--ignore-robots        do not honour robots.txt
--no-time-based        skip time based SQL injection
--callback-url URL     listener you control, used to confirm SSRF
--oob-log PATH         your listener's access log, checked for the callback
--kill-file PATH       stop the run when this file appears
--quiet                print only the report paths
```

## The report

Each run writes up to three files into the output folder:

- `.html` - one self contained page you can email or attach to a ticket. Score,
  findings at a glance, then every finding with its evidence, then the pages
  crawled, the parameters tested, what was skipped and why, and the limits of
  the assessment.
- `.md` - the same content as Markdown, for notes and issue trackers.
- `.json` - the full result set, for tracking changes between runs.

### How the score works

Start at 100 and subtract for each finding: 25 per critical, 15 per high, 8 per
medium, 3 per low. The result maps to a grade: A (90+), B (75+), C (60+), D
(40+), F below that. Same weights as Tito Recon, so the two reports read
consistently. The score is a conversation starter, not a certification.

### Confidence

- **Confirmed** - the evidence in the report proves it.
- **Likely** - the evidence is strong, but a browser or a human should finish it.
- **Needs review** - a signal was found, not a proof.

Anything that is not Confirmed should be checked by hand before it goes into a
client deliverable.

## What it cannot detect

Being straight about the gaps is part of using this well.

- **Stored XSS and DOM XSS.** Only reflected XSS is tested. Nothing is saved to
  the target, so stored XSS is out of reach by design.
- **Blind and out-of-band SQL injection.** The tool proves injection through
  errors, page differences and timing. It does not extract data, so it cannot
  show how much data sits behind a finding.
- **Second order injection.** Data that is written now and used unsafely later
  is not followed.
- **JSON, XML and multipart bodies.** Only query parameters and `GET` or search
  `POST` form fields are tested. API endpoints that take a JSON body, and file
  uploads, are not touched.
- **JavaScript-rendered pages.** The crawler reads HTML, not a browser. Single
  page apps that build their links in JavaScript will look almost empty, and
  their client-side routes are never tested.
- **Authenticated areas**, unless you supply `--header` or `--cookie` for the
  run.
- **WAF evasion.** Payloads are plain. A web application firewall will often
  block them, and a block is not a finding.
- **Business logic, access control, race conditions, deserialization, header
  injection.** Different tools, different tests.
- **SSRF beyond the signal.** Without `--callback-url` the tool can only report
  that the server tried to fetch a host that does not exist. It never probes
  internal addresses on its own.
- **Subdomains and other hosts.** Scope is the host and port you name.

The crawler is bounded too: `--max-pages` and `--max-depth` decide how much of
the site is seen, and `robots.txt` is honoured unless you pass
`--ignore-robots`.

## Safety model

Three layers, in order:

1. **Scope.** One host and port. Every request goes through a same origin check
   that raises rather than sending anything outside it. Private and loopback
   targets are refused unless `--allow-private` says a staging box is intended.
2. **Benign traffic.** Read-only methods, benign payloads, no exploitation, no
   data extraction. Forms that look state changing are skipped, and so are
   password, hidden, file and CSRF fields.
3. **Pacing and a brake.** `--delay` (0.4s by default), an optional `--rate`,
   `--max-requests`, `--max-seconds`, and `--kill-file`. Ctrl-C stops the run
   and still writes the report for everything proven up to that point.

## Project layout

```
tito_strike.py             command line entry point
titostrike/
  cli.py                   arguments, the run, the output files
  safety.py                scope, authorisation, rate limiting, budget, kill file
  http.py                  urllib client: no redirect following, size caps
  crawl.py                 same origin crawler, links, forms, injection points
  payloads.py              the payload sets and the exposed file list
  checks.py                SQLi, XSS, open redirect, SSRF, exposed files
  analysis.py              findings, severity, score
  report.py                HTML, Markdown and JSON output
examples/vulnerable_app.py deliberately broken toy app, localhost only
examples/sample-report.*   the report a scan of that app produces
tests/test_strike.py       unit tests plus an end to end scan of the toy app
```

Run the tests with:

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

Tito Strike is provided for authorised security testing and education. The
operator is responsible for having permission for every target they scan. The
author accepts no liability for misuse or for damage caused by running this
tool against systems without authorization.
