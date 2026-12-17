"""The payload sets, and why each one is safe to send.

Every payload here is chosen so that the worst case on the target is a
read-only query that returns nothing, an error message, or a reflected string.
There is no UNION extraction, no stacked query, no file read or write, no
command execution, no DROP and no sleep longer than a few seconds. Anything
that would change data is out of scope by design, not by configuration.
"""

from __future__ import annotations

import re

CANARY_HOST = "tito-strike-canary.example"  # reserved TLD: never resolves, never a real third party

# --- SQL injection -------------------------------------------------------

# Cheap quote and syntax breakers. If the application concatenates input into a
# query, one of these usually produces a database error.
SQL_ERROR_PAYLOADS = [
    "'",
    '"',
    "')",
    "'||'",
    "1'",
]

# Error text that only a database produces. Matched case-insensitively against
# the response body.
SQL_ERROR_SIGNATURES = [
    (r"you have an error in your sql syntax", "MySQL/MariaDB syntax error"),
    (r"warning:\s*mysql", "PHP MySQL warning"),
    (r"mysqli?_", "MySQL function name leaked"),
    (r"pg_query\(\)|pg_exec\(\)", "PostgreSQL function name leaked"),
    (r"postgresql.*error|error.*postgresql", "PostgreSQL error"),
    (r"unterminated quoted string at or near", "PostgreSQL quoting error"),
    (r"microsoft ole db provider for sql server", "MSSQL OLE DB provider"),
    (r"odbc sql server driver", "MSSQL ODBC driver"),
    (r"\[sql server\]|incorrect syntax near", "MSSQL syntax error"),
    (r"ora-\d{4,5}", "Oracle ORA error"),
    (r"quoted string not properly terminated", "Oracle quoting error"),
    (r"sqlite3?\.(?:operational|programming)error|sqlite error", "SQLite error"),
    (r"sqlstate\[", "SQLSTATE driver error"),
    (r"unclosed quotation mark after the character string", "MSSQL quoting error"),
    (r"syntax error at or near", "SQL syntax error"),
    (r"jdbc|hibernate.*exception.*sql|org\.postgresql\.util\.psqlexception", "Java SQL exception"),
]

# Boolean pairs: the first should look like the untouched page, the second
# should look like a query that returned nothing.
SQL_BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    ("' AND 1=1-- -", "' AND 1=2-- -"),
]

# Time based. Small delays only, and no statement separator anywhere.
SQL_TIME_PAYLOADS = [
    ("' AND SLEEP({n})-- -", "MySQL SLEEP()"),
    ("' AND 1=(SELECT 1 FROM pg_sleep({n}))-- -", "PostgreSQL pg_sleep()"),
    ("1 AND SLEEP({n})", "MySQL SLEEP(), numeric context"),
]
SQL_TIME_SECONDS = 3

# --- Cross site scripting -------------------------------------------------

def xss_marker(token: str) -> str:
    return "tsx" + token


def xss_payloads(token: str):
    """(payload, what it proves) pairs, most harmless first."""
    tag = xss_marker(token)
    return [
        (tag, "reflection"),
        ("<" + tag + ">", "html"),
        ('"><' + tag + ">", "attribute"),
        ("'><" + tag + ">", "attribute-single"),
        ('" ' + tag + '="1', "attribute-injection"),
    ]


# --- Open redirect --------------------------------------------------------

REDIRECT_PARAM_WORDS = (
    "url", "uri", "next", "redirect", "redirect_uri", "redirect_url", "return",
    "returnurl", "return_url", "returnto", "continue", "dest", "destination",
    "target", "redir", "r", "u", "link", "goto", "go", "out", "forward",
    "back", "from", "to", "ref", "referer", "referrer", "site", "view", "page",
    "callback", "checkout", "success", "cancel", "domain", "host", "location",
)

REDIRECT_PAYLOADS = [
    "https://%s/tsx-redirect" % CANARY_HOST,
    "//%s/tsx-redirect" % CANARY_HOST,
]

# --- SSRF -----------------------------------------------------------------

SSRF_PARAM_WORDS = (
    "url", "uri", "src", "source", "host", "domain", "webhook", "callback",
    "proxy", "fetch", "load", "image", "img", "avatar", "feed", "rss",
    "import", "remote", "endpoint", "api", "server", "site", "link", "target",
    "dest", "destination", "path", "file", "page", "view", "open", "resource",
    "request", "wsdl", "xml", "return", "next", "redirect", "u", "r",
)

SSRF_ERROR_SIGNATURES = [
    (r"getaddrinfo|name or service not known|temporary failure in name resolution",
     "DNS resolution failed inside the application"),
    (r"could not resolve host|curl error|failed to open stream", "outbound HTTP client error"),
    (r"connection refused|econnrefused", "connection attempt refused"),
    (r"no route to host|enetunreach|network is unreachable", "network unreachable from the server"),
    (r"urlopen error|httperror|requests\.exceptions|ssrf", "server-side fetch error"),
    (r"invalid url|malformed url|unknown url type|unsupported protocol", "URL handler error"),
    (r"dial tcp|i/o timeout|context deadline exceeded", "server-side dial error"),
]

# --- Exposed files --------------------------------------------------------

# path, severity, human title, signature (regex), what a hit means
EXPOSED_FILES = [
    ("/.git/HEAD", "high", "Exposed .git directory",
     r"^ref:\s+refs/", "The git metadata directory is served. Full source history can be reconstructed from it."),
    ("/.git/config", "high", "Exposed .git/config",
     r"\[core\]|repositoryformatversion", "Git configuration is readable, including remote URLs and sometimes credentials."),
    ("/.svn/entries", "medium", "Exposed .svn directory",
     r"^\d+\s*$|dir\s*\n", "Subversion metadata is served."),
    ("/.env", "critical", "Exposed .env file",
     r"^[A-Z0-9_]{3,}\s*=", "Environment file with application secrets (database passwords, API keys) is downloadable."),
    ("/.env.local", "critical", "Exposed .env.local file",
     r"^[A-Z0-9_]{3,}\s*=", "Local environment file with application secrets is downloadable."),
    ("/config.php.bak", "high", "Backup of a PHP config file",
     r"<\?php|DB_PASSWORD|password", "A backup copy of the configuration is downloadable."),
    ("/wp-config.php.bak", "critical", "WordPress config backup",
     r"DB_PASSWORD|DB_NAME", "Database credentials for the WordPress install are downloadable."),
    ("/phpinfo.php", "medium", "phpinfo() page reachable",
     r"PHP Version|phpinfo\(\)", "Full PHP configuration, paths and loaded modules are disclosed."),
    ("/server-status", "medium", "Apache server-status reachable",
     r"Apache Server Status|Server uptime", "Current requests, client IPs and internal URLs are disclosed."),
    ("/.DS_Store", "low", "Exposed .DS_Store",
     r"Bud1", "A macOS metadata file leaks the names of files in that directory."),
    ("/backup.zip", "high", "Downloadable backup archive",
     r"^PK\x03\x04", "A site backup archive is downloadable."),
    ("/backup.sql", "high", "Downloadable SQL dump",
     r"CREATE TABLE|INSERT INTO|-- MySQL dump", "A database dump is downloadable."),
    ("/db.sql", "high", "Downloadable SQL dump",
     r"CREATE TABLE|INSERT INTO|-- MySQL dump", "A database dump is downloadable."),
    ("/web.config", "medium", "IIS web.config served",
     r"<configuration|connectionString", "IIS configuration is served as text."),
    ("/composer.lock", "low", "Composer lock file served",
     r'"packages"|"content-hash"', "Exact dependency versions are disclosed, which helps an attacker pick exploits."),
    ("/package.json", "low", "package.json served",
     r'"dependencies"|"name"\s*:', "Node dependency versions are disclosed."),
    ("/.htaccess", "low", "Exposed .htaccess",
     r"RewriteEngine|AuthUserFile|Deny from", "Server rewrite and access rules are disclosed."),
    ("/actuator/env", "high", "Spring Boot actuator /env",
     r'"propertySources"|"activeProfiles"', "Spring Boot environment and configuration are exposed."),
    ("/actuator/health", "low", "Spring Boot actuator /health",
     r'"status"\s*:\s*"UP"', "Actuator endpoint is publicly reachable."),
    ("/swagger-ui.html", "low", "Swagger UI exposed",
     r"swagger-ui|Swagger UI", "The API documentation is public; check whether it exposes unauthenticated endpoints."),
    ("/crossdomain.xml", "low", "Permissive crossdomain.xml",
     r'allow-access-from domain="\*"', "Flash/legacy policy allows any origin."),
    ("/id_rsa", "critical", "Private SSH key downloadable",
     r"BEGIN (?:RSA|OPENSSH) PRIVATE KEY", "A private key is served over HTTP."),
    ("/.aws/credentials", "critical", "AWS credentials file exposed",
     r"aws_access_key_id", "Cloud credentials are downloadable."),
    ("/Dockerfile", "low", "Dockerfile exposed",
     r"^FROM\s+\S+", "Build instructions and base images are disclosed."),
]

ERROR_SQL_RE = [(re.compile(pattern, re.IGNORECASE), label)
                for pattern, label in SQL_ERROR_SIGNATURES]
ERROR_SSRF_RE = [(re.compile(pattern, re.IGNORECASE), label)
                 for pattern, label in SSRF_ERROR_SIGNATURES]


def url_like(value: str) -> bool:
    value = (value or "").strip()
    return bool(re.match(r"^(https?:)?//", value, re.IGNORECASE)) or value.startswith("/")


def param_named(name: str, words) -> bool:
    low = (name or "").lower()
    return any(word == low or word in low for word in words)
