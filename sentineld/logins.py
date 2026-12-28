"""
Password guessing in an access log, including the kinds a rate limit misses: a few
tries an hour, or one try from each of many addresses.

A log shows no user names, so this counts refused logins. It knows a refusal by its
status, 401 or 403. A site that answers a wrong password with 200 looks like it
succeeded; only WordPress, where that answer is known, is recognised.
"""

from __future__ import annotations

import re
from collections import OrderedDict, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Deque, Dict, Optional, Tuple

# One path segment, such as /login, /login.php, /users/sign_in or /admin-login.
_PATH = re.compile(
    r"/(?:[a-z0-9]{1,30}[-_]){0,2}"
    r"(?:(?P<login>log[-_]?[io]n|sign[-_]?in)(?:\.\w{1,5})?(?=/|$)"
    # Only at the end: apps call /auth/refresh or /auth/me for visitors who never logged in.
    r"|(?P<api>auth|authenticate|authentication|oauth2?|token|sessions?|sso|cas)(?:\.\w{1,5})?(?=/?$)"
    r"|(?P<admin>admin|administrator|phpmyadmin|manager)(?:\.\w{1,5})?(?=/|$))", re.IGNORECASE)
_WORDPRESS = re.compile(r"/wp-login\.php$", re.IGNORECASE)


def outcome(method: str, path: str, status: int) -> Optional[Tuple[str, bool]]:
    """(kind of login page, whether it was refused), or None if this was not a login attempt."""
    path = path.split("?", 1)[0]
    m = _PATH.search(path)
    if not m:
        return None
    kind, posted = ("admin" if m["admin"] else "login"), method.upper() == "POST"
    if m["api"] and not posted:                 # asks whether there is a session
        return None
    if posted and status == 200 and _WORDPRESS.search(path):
        return kind, True                       # a correct password is answered with 302
    if status == 401:                           # also HTTP Basic, on any method
        return kind, True
    if posted and status == 403 and kind == "login":
        return kind, True
    # Opening the form is no login, but reaching a page behind HTTP Basic is one.
    if 200 <= status < 400 and (posted or kind == "admin"):
        return kind, False
    return None


@dataclass
class _Client:
    refused: Deque[float]
    seen: float = 0.0
    succeeded: bool = False
    reported: bool = False


@dataclass
class _Kind:
    clients: "OrderedDict[str, _Client]" = field(default_factory=OrderedDict)
    failing: int = 0            # clients that were refused and never got in
    succeeded: int = 0
    reported: bool = False


class LoginWatch:
    """
    Feed it every request. *window* is in seconds; *failures* is how many refused logins
    from one address, or how many refused addresses, are worth a report.
    """

    def __init__(self, window: float = 21_600, failures: int = 20, max_clients: int = 20_000):
        self.window, self.failures, self.max_clients = window, max(1, failures), max(1, max_clients)
        self._kinds: Dict[str, _Kind] = defaultdict(_Kind)

    def feed(self, ip: str, time: Optional[datetime], method: str, path: str, status: int) -> Tuple[int, int]:
        """(refused logins from this address, refused addresses); 0 for what is not new or not enough."""
        result = outcome(method, path, status) if time else None
        if result is None or time is None:
            return 0, 0
        (name, refused), now = result, time.timestamp()
        kind = self._kinds[name]
        client = self._client(kind, ip, now)
        if refused:
            client.refused.append(now)
            kind.failing += len(client.refused) == 1 and not client.succeeded
        elif not client.succeeded:
            client.succeeded = True
            kind.succeeded += 1
            kind.failing -= bool(client.refused)
        return self._one(client), self._many(kind)

    # -- internal ---------------------------------------------------------- #

    def _client(self, kind: _Kind, ip: str, now: float) -> _Client:
        while kind.clients:
            oldest = next(iter(kind.clients))
            # abs(): joined logs jump back in time.
            if abs(now - kind.clients[oldest].seen) <= self.window and (
                    ip in kind.clients or len(kind.clients) < self.max_clients):
                break
            self._drop(kind, oldest)
        client = kind.clients.get(ip)
        if client is None:
            client = kind.clients[ip] = _Client(deque(maxlen=self.failures))
        client.seen = now
        kind.clients.move_to_end(ip)
        return client

    @staticmethod
    def _drop(kind: _Kind, ip: str) -> None:
        client = kind.clients.pop(ip)
        kind.succeeded -= client.succeeded
        kind.failing -= bool(client.refused) and not client.succeeded

    def _one(self, client: _Client) -> int:
        enough = (len(client.refused) == self.failures
                  and max(client.refused) - min(client.refused) <= self.window)
        new, client.reported = enough and not client.reported, enough
        return len(client.refused) if new else 0

    def _many(self, kind: _Kind) -> int:
        """Many addresses, and nearly all of them refused. A busy site has many failures
        too, but most of its visitors get in."""
        enough = kind.failing >= self.failures and kind.failing >= 4 * kind.succeeded
        if enough and not kind.reported:
            kind.reported = True
            return kind.failing
        if kind.failing < self.failures / 2:
            kind.reported = False
        return 0
