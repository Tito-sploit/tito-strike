"""Safety layer: scope, authorisation, rate limiting, budgets and the kill switch.

Every request the scanner makes passes through this module. The rules are
deliberately blunt: no authorisation flag, no scan; one host at a time; a hard
request budget; a wall clock limit; and a kill file that stops the run the
moment it appears.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import time
from urllib.parse import urlsplit


class StrikeError(Exception):
    """Base class for anything that should stop the run with a clear message."""


class NotAuthorized(StrikeError):
    pass


class OutOfScope(StrikeError):
    pass


class BudgetExhausted(StrikeError):
    pass


class Stopped(StrikeError):
    pass


# Paths and parameter values that look like they change or destroy state. The
# crawler never follows them and the injection tests never touch them. This is
# a second line of defence: the tool only sends read-only requests anyway.
DESTRUCTIVE_WORDS = (
    "logout", "log-out", "signout", "sign-out", "delete", "remove", "destroy",
    "drop", "truncate", "purge", "unsubscribe", "cancel", "checkout", "pay",
    "payment", "transfer", "withdraw", "refund", "approve", "reject",
    "reset", "deactivate", "suspend", "revoke", "shutdown", "reboot",
    "restart", "terminate", "kill", "install", "upload", "import",
    "restore", "rollback", "commit", "publish", "send", "submit", "save",
    "update", "edit", "create", "register", "signup", "sign-up", "order",
    "buy", "add-to-cart", "cart", "vote", "like", "follow", "subscribe",
    "confirm", "verify-email", "change-password", "password-reset",
)

# File extensions worth crawling. Anything else is a download, not a page.
CRAWLABLE_EXTENSIONS = (
    "", ".html", ".htm", ".php", ".php3", ".php4", ".php5", ".phtml", ".asp",
    ".aspx", ".ashx", ".jsp", ".jspx", ".do", ".action", ".cgi", ".pl",
    ".py", ".rb", ".shtml", ".xhtml", ".json", ".xml",
)

PRIVATE_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "::1/128", "fc00::/7",
        "fe80::/10",
    )
]


def normalize_target(raw: str):
    """Return (scheme, host, port, base_url) for a target, or raise OutOfScope."""
    raw = (raw or "").strip()
    if not raw:
        raise OutOfScope("no target given")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise OutOfScope("target must be http or https, not %r" % parts.scheme)
    if not parts.hostname:
        raise OutOfScope("target has no host")
    host = parts.hostname.lower()
    port = parts.port or (443 if parts.scheme == "https" else 80)
    base = "%s://%s%s" % (
        parts.scheme,
        host if ":" not in host else "[%s]" % host,
        "" if port == (443 if parts.scheme == "https" else 80) else ":%d" % port,
    )
    if parts.path not in ("", "/"):
        base += parts.path.rstrip("/")
    return parts.scheme, host, port, base


def is_private_host(host: str) -> bool:
    """True when the host resolves to a private, loopback or link-local address."""
    addresses = []
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        try:
            for info in socket.getaddrinfo(host, None):
                addresses.append(info[4][0])
        except (socket.gaierror, UnicodeError):
            return False
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address.split("%")[0])
        except ValueError:
            continue
        if any(ip in net for net in PRIVATE_NETS):
            return True
    return False


def looks_destructive(text: str) -> bool:
    """True when a URL or form looks like it changes state."""
    low = (text or "").lower()
    return any(word in low for word in DESTRUCTIVE_WORDS)


def crawlable_url(path: str) -> bool:
    leaf = (path or "/").rsplit("/", 1)[-1].lower()
    if "." not in leaf:
        return True
    return any(leaf.endswith(ext) for ext in CRAWLABLE_EXTENSIONS if ext)


class Scope:
    """Same-origin guard. The scanner never leaves the target's host and port."""

    def __init__(self, base_url: str):
        scheme, host, port, base = normalize_target(base_url)
        self.scheme = scheme
        self.host = host
        self.port = port
        self.base_url = base
        self.prefix = urlsplit(base).path.rstrip("/")

    def contains(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        if parts.scheme not in ("http", "https"):
            return False
        if (parts.hostname or "").lower() != self.host:
            return False
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if port != self.port:
            return False
        if self.prefix and not parts.path.startswith(self.prefix):
            return False
        return True

    def check(self, url: str) -> str:
        if not self.contains(url):
            raise OutOfScope("refusing to touch %s: outside %s" % (url, self.base_url))
        return url


class RateLimiter:
    """Minimum spacing between requests, plus a simple per-second cap."""

    def __init__(self, delay: float = 0.4, per_second: float = 0.0):
        self.delay = max(0.0, float(delay))
        self.per_second = max(0.0, float(per_second))
        if self.per_second:
            self.delay = max(self.delay, 1.0 / self.per_second)
        self._next = 0.0
        self._lock_times = []

    def wait(self) -> float:
        """Sleep as needed. Returns how long it waited."""
        now = time.monotonic()
        target = self._next
        if self.delay:
            target = max(target, now + self.delay)
        slept = 0.0
        if target > now:
            slept = target - now
            time.sleep(slept)
        self._next = time.monotonic() + self.delay
        return slept


class Budget:
    """Hard cap on requests and on wall clock time."""

    def __init__(self, max_requests: int = 3000, max_seconds: float = 1800.0,
                 kill_file: str = ""):
        self.max_requests = int(max_requests)
        self.max_seconds = float(max_seconds)
        self.kill_file = kill_file
        self.started = time.monotonic()
        self.used = 0

    def spend(self) -> None:
        if self.kill_file and os.path.exists(self.kill_file):
            raise Stopped("kill file %s appeared, stopping" % self.kill_file)
        if self.max_seconds and time.monotonic() - self.started > self.max_seconds:
            raise Stopped("time limit of %.0fs reached, stopping" % self.max_seconds)
        if self.used >= self.max_requests:
            raise BudgetExhausted(
                "request budget of %d used up, stopping" % self.max_requests
            )
        self.used += 1

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started


def require_authorization(flag: bool, target: str) -> None:
    """Refuse to run unless the operator confirmed authorisation in writing."""
    if not flag:
        raise NotAuthorized(
            "refusing to run: pass --authorized to confirm you own %s or have "
            "written permission to test it" % (target or "the target")
        )
