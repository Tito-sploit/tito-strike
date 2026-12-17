# Tito Strike report - http://127.0.0.1:8844

Client: **Demo Shop (test fixture)**
Generated: 17 December 2026, 15:07 EET · Tito Strike 1.0.0

**Score: 0/100 (grade F)**

| Critical | High | Medium | Low |
| --- | --- | --- | --- |
| 3 | 2 | 2 | 0 |

Covered: 7 pages, 8 parameters, 148 requests, 7s.

## 1. [CRITICAL] Exposed .env file

- **Where**: `GET http://127.0.0.1:8844/.env`
- **Confidence**: Confirmed
- **Reference**: CWE-538

**Evidence**

```
GET http://127.0.0.1:8844/.env returned HTTP 200 and matched the file's own format:
APP_ENV=***
DB_PASSWORD=***
SECRET_KEY=***
```

**What it means**: Environment file with application secrets (database passwords, API keys) is downloadable. The file was downloaded during the test, read and not kept; values in this report are masked.

**Fix**: Remove the file from the web root (or block it in the server configuration), rotate any secret it contains, and add a deployment check so it cannot come back.

**Reproduce**

```
GET http://127.0.0.1:8844/.env
```

## 2. [CRITICAL] SQL injection (boolean-based, confirmed by differential)

- **Where**: `GET http://127.0.0.1:8844/item?ref=abc` parameter `ref`
- **Confidence**: Confirmed
- **Reference**: CWE-89

**Evidence**

```
Payload "' AND '1'='1" behaves like the normal page, payload "' AND '1'='2" does not: the true condition returned a page 95% similar to the untouched page, the false condition only 24%.
```

**What it means**: Adding a boolean condition to the ref parameter changes the response depending on whether the condition is true. Only a database evaluating that condition explains the difference. The payloads used read nothing and write nothing; the check compares two responses, it does not extract data.

**Fix**: Use parameterised queries for every query. If an ORM is in use, check for raw fragments built with string formatting.

**Reproduce**

```
GET http://127.0.0.1:8844/item?ref=abc%27+AND+%271%27%3D%271
--- versus ---
GET http://127.0.0.1:8844/item?ref=abc%27+AND+%271%27%3D%272
```

## 3. [CRITICAL] SQL injection (database error triggered)

- **Where**: `GET http://127.0.0.1:8844/product?id=1` parameter `id`
- **Confidence**: Confirmed
- **Reference**: CWE-89

**Evidence**

```
Payload "'" produced a database error: MySQL/MariaDB syntax error
<html><body><h1>Database error</h1><p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '&#x27;'</p></body></html>
```

**What it means**: A single quote in the id parameter was passed into a database query, which returned the database's own error message. That means the value reaches the query text rather than a bound parameter. No data was read or changed during this test: the payload only broke the syntax.

**Fix**: Use parameterised queries (prepared statements) for every query, never string concatenation. Then suppress database error text in responses and log it server-side instead.

**Reproduce**

```
GET http://127.0.0.1:8844/product?id=%27
```

## 4. [HIGH] Reflected cross-site scripting (unescaped reflection)

- **Where**: `GET http://127.0.0.1:8844/search` parameter `q`
- **Confidence**: Confirmed
- **Reference**: CWE-79

**Evidence**

```
Payload '<tsxb7d724x>' came back verbatim in text context:
<html><body><h1>Results for <tsxb7d724x></h1><p>3 items matched your search.</p></body></html>
```

**What it means**: The q parameter is written into the page without encoding, in text context. The payload used here only adds an unknown element name, so nothing executed during the test; the response was not rendered in a browser. What is proven is that an attacker's markup survives into the page, which is the precondition for script execution. Confirm impact in a browser with the client's own content security policy in place before writing it up as script execution.

**Fix**: Encode output for the context it lands in (HTML entity encoding for text, attribute encoding for attributes) and treat all input as text. Add a content security policy as a second layer.

**Reproduce**

```
GET http://127.0.0.1:8844/search
```

## 5. [HIGH] Reflected cross-site scripting (unescaped reflection)

- **Where**: `POST http://127.0.0.1:8844/search` parameter `q`
- **Confidence**: Confirmed
- **Reference**: CWE-79

**Evidence**

```
Payload '<tsxb7d724x>' came back verbatim in text context:
<html><body><h1>Results for <tsxb7d724x></h1><p>3 items matched your search.</p></body></html>
```

**What it means**: The q parameter is written into the page without encoding, in text context. The payload used here only adds an unknown element name, so nothing executed during the test; the response was not rendered in a browser. What is proven is that an attacker's markup survives into the page, which is the precondition for script execution. Confirm impact in a browser with the client's own content security policy in place before writing it up as script execution.

**Fix**: Encode output for the context it lands in (HTML entity encoding for text, attribute encoding for attributes) and treat all input as text. Add a content security policy as a second layer.

**Reproduce**

```
POST http://127.0.0.1:8844/search
q=%3Ctsxb7d724x%3E
```

## 6. [MEDIUM] Open redirect

- **Where**: `GET http://127.0.0.1:8844/redirect?next=/search` parameter `next`
- **Confidence**: Confirmed
- **Reference**: CWE-601

**Evidence**

```
Payload 'https://tito-strike-canary.example/tsx-redirect' produced HTTP 302 with Location: https://tito-strike-canary.example/tsx-redirect
```

**What it means**: The application sends the visitor to whatever address the next parameter contains, without checking it. Attackers use this to make phishing links that start on the client's real domain. The canary host used here is in the reserved .example domain, so no third party received a request.

**Fix**: Redirect only to a server-side allowlist of known paths or hosts. Never take a destination host from the request.

**Reproduce**

```
GET http://127.0.0.1:8844/redirect?next=https%3A%2F%2Ftito-strike-canary.example%2Ftsx-redirect
```

## 7. [MEDIUM] Possible server-side request forgery

- **Where**: `GET http://127.0.0.1:8844/fetch?url=https://example.com/feed` parameter `url`
- **Confidence**: Needs review
- **Reference**: CWE-918

**Evidence**

```
Payload 'http://tito-strike-canary.example/tsxee878a' produced: DNS resolution failed inside the application
<html><body><h1>Import failed</h1><p>getaddrinfo failed for http://tito-strike-canary.example/tsxee878a: Name or service not known</p></body></html>
```

**What it means**: The url parameter looks like a URL, and pointing it at a host that does not exist made the server report an outbound connection failure. That is a strong sign the server fetches the address itself, but it is not proof: confirm with an out-of-band listener using --callback-url and --oob-log before reporting it as confirmed.

**Fix**: Allowlist destinations, block private and link-local ranges, and do not pass user-supplied URLs to an HTTP client unvalidated.

**Reproduce**

```
GET http://127.0.0.1:8844/fetch?url=http%3A%2F%2Ftito-strike-canary.example%2Ftsxee878a
```

## Limits of this assessment

- Only the target's own host and port were touched. Subdomains, APIs on other hosts and anything outside the crawled path were left alone.
- Every request was a GET or a form POST carrying benign test strings. The tool has no code path that writes, deletes or changes data, and it never sends UNION, stacked queries, file reads, shell commands or long sleeps.
- Detection is differential: a finding rests on a response that changed in a way only the vulnerable behaviour explains. Where that is not possible the finding says so and is marked Likely or Needs review.
- No data was extracted. A confirmed SQL injection shows that the query can be influenced, not how much data sits behind it.
- Cross-site scripting is tested by reflection only. Stored and DOM-based XSS, and script execution inside a browser, are out of scope for this run.
- SSRF is confirmed only when an out-of-band callback is received. Without one, a failed outbound connection from the server is reported as Needs review.
- Time-based SQL injection is best effort: it is skipped on slow pages and on targets that answer in over two seconds.
- The crawler is bounded by page, depth and request limits, honours robots.txt unless told not to, and skips anything that looks state-changing.
- An authenticated area is only covered if session headers or cookies were supplied for this run.
- This is automated detection, not a penetration test. Anything marked Likely or Needs review should be confirmed by hand before it goes in a client report.

---

This assessment of http://127.0.0.1:8844 was run on 17 December 2026, 15:07 EET by Tito Strike, on the instruction of the operator, who confirmed with --authorized that the target is owned by the client or covered by written permission to test it.
