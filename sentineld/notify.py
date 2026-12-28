"""
Alerts to a webhook: a summary now and then, of what ``logs --follow`` found.

    from sentineld.notify import Notifier

    with Notifier("https://example.com/hook") as notifier:
        for alert in alerts:                        # as LiveAnalyzer.feed returns them
            notifier.add(alert)

What is sent: when the alerts came, how many, how severe, the kinds of attack, and from how many
addresses. The addresses themselves only if *addresses* is set, and a *name* only if one is
given. Never a path, a parameter, a user agent, a piece of the log or anything else that a
visitor wrote.

Alerts are added up, not queued. At most one message goes out in *every* seconds, however many
alerts there are; what a failed message held is part of the next one. So neither a flood of
attacks nor a receiver that is down can fill the memory.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import urlsplit

from .agents.reporting import printable
from .signatures import Severity

SHAPES = ("json", "slack", "discord", "ntfy")
DEFAULT_EVERY = 60.0

_GATHER = 2.0                   # seconds the first alert waits for others
_LONGEST_WAIT = 900.0           # between two tries
_MAX_KINDS = 500                # of attack, told apart
_MAX_ADDRESSES = 1_000          # counted per kind
_SHOWN_KINDS = 10
_SHOWN_ADDRESSES = 3


# --------------------------------------------------------------------------- #
# Where to
# --------------------------------------------------------------------------- #

def read_url(given: str) -> str:
    """The URL itself, or what ``env:NAME`` or ``file:PATH`` holds. Whoever has the URL of a
    chat can write there, and a command line can be read by every user of the machine."""
    source, _, name = given.partition(":")
    if source == "env":
        url = os.environ.get(name, "")
        if not url.strip():
            raise ValueError(f"--notify: the environment variable {name} is not set")
    elif source == "file":
        with open(name, encoding="utf-8") as fh:
            url = fh.readline(10_000)
    else:
        url = given
    return check_url(url.strip())


def _is_here(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def check_url(url: str) -> str:
    """Raises :class:`ValueError`, without repeating the URL, which may be a secret."""
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname or "", parts.port
    except ValueError:
        raise ValueError("--notify: this is not a valid URL") from None
    if not re.fullmatch(r"[!-~]+", url) or not host or parts.scheme not in ("https", "http"):
        raise ValueError("--notify: expected a URL such as https://example.com/hook, env:NAME or file:PATH")
    if parts.scheme == "http" and not _is_here(host):
        raise ValueError("--notify: the URL must start with https:// (http:// only for this machine)")
    if "@" in parts.netloc:
        raise ValueError("--notify: a user name or password in the URL is not supported")
    return url.partition("#")[0]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None             # the report is for the address that was given, and for no other


# --------------------------------------------------------------------------- #
# What
# --------------------------------------------------------------------------- #

class _Kind(NamedTuple):
    severity: str
    name: str                   # category/technique


@dataclass
class _Tally:
    count: int = 0
    addresses: Set[str] = field(default_factory=set)


@dataclass
class _Batch:
    """The alerts since the last message, added up."""

    since: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    total: int = 0
    severities: Dict[str, int] = field(default_factory=dict)
    kinds: Dict[_Kind, _Tally] = field(default_factory=dict)

    def add(self, alert: Dict[str, Any]) -> None:
        self._count(_Kind(alert["severity"], f"{alert['category']}/{alert['technique']}"), 1, _address(alert["ip"]))
        self.severities[alert["severity"]] = self.severities.get(alert["severity"], 0) + 1
        self.total += 1

    def merge(self, later: "_Batch") -> None:
        for kind, tally in later.kinds.items():
            self._count(kind, tally.count, tally.addresses)
        for severity, count in later.severities.items():
            self.severities[severity] = self.severities.get(severity, 0) + count
        self.total += later.total

    def _count(self, kind: _Kind, count: int, addresses: Set[str]) -> None:
        if kind not in self.kinds and len(self.kinds) >= _MAX_KINDS:
            return              # still part of the total
        tally = self.kinds.setdefault(kind, _Tally())
        tally.count += count
        for address in addresses:
            if len(tally.addresses) < _MAX_ADDRESSES:
                tally.addresses.add(address)

    def worst_first(self) -> List[Tuple[_Kind, _Tally]]:
        return sorted(self.kinds.items(), key=lambda kt: (-Severity[kt[0].severity], -kt[1].count, kt[0].name))


def _address(text: str) -> Set[str]:
    """Only what really is an address: some logs hold whatever the client claimed."""
    try:
        return {str(ipaddress.ip_address(text.partition("%")[0]))}
    except ValueError:
        return set()


def _summary(batch: _Batch, name: str, addresses: bool) -> Dict[str, Any]:
    kinds = batch.worst_first()
    report: Dict[str, Any] = {
        "source": "sentineld", "name": name,
        "since": batch.since.isoformat(timespec="seconds"),
        "until": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "alerts": batch.total, "highest": max(batch.severities, key=lambda s: Severity[s]),
        "severities": batch.severities,
        "kinds": [{"severity": k.severity, "kind": printable(k.name)[:120], "alerts": t.count, "address_count": len(t.addresses)}
                  for k, t in kinds[:_SHOWN_KINDS]],
        "more_kinds": max(0, len(kinds) - _SHOWN_KINDS),
    }
    if addresses:
        for shown, (_, tally) in zip(report["kinds"], kinds):
            shown["addresses"] = sorted(tally.addresses)[:_SHOWN_ADDRESSES]
    return report


def _plural(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


def _as_text(report: Dict[str, Any]) -> str:
    name = f" ({report['name']})" if report["name"] else ""
    lines = [f"sentineld{name}: {_plural(report['alerts'], 'alert', 'alerts')} since {report['since'][11:19]} UTC, "
             f"highest {report['highest']}"]
    for k in report["kinds"]:
        line = f"{k['severity']} {k['kind']}: {k['alerts']}"
        if k["address_count"]:
            line += f" from {_plural(k['address_count'], 'address', 'addresses')}"
        if k.get("addresses"):
            line += f" ({', '.join(k['addresses'])}{', ...' if k['address_count'] > len(k['addresses']) else ''})"
        lines.append(line)
    if report["more_kinds"]:
        lines.append(f"and {_plural(report['more_kinds'], 'more kind', 'more kinds')}")
    return "\n".join(lines)


def _slack(report: Dict[str, Any]) -> bytes:
    text = _as_text(report).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return json.dumps({"text": text, "mrkdwn": False}).encode()


def _discord(report: Dict[str, Any]) -> bytes:
    text = re.sub(r"([\\*_~`|>#\[\]()<@:-])", r"\\\1", _as_text(report))
    return json.dumps({"content": text[:2000], "allowed_mentions": {"parse": []}}).encode()


_RENDER: Dict[str, Tuple[str, Callable[[Dict[str, Any]], bytes]]] = {
    "json": ("application/json", lambda report: json.dumps(report).encode()),
    "slack": ("application/json", _slack),
    "discord": ("application/json", _discord),
    "ntfy": ("text/plain; charset=utf-8", lambda report: _as_text(report).encode("utf-8")[:4000]),
}


# --------------------------------------------------------------------------- #
# Sending
# --------------------------------------------------------------------------- #

class _Failed(Exception):
    def __init__(self, reason: str, wait: float = 0.0):
        super().__init__(reason)
        self.wait = wait


def _to_stderr(text: str) -> None:
    print(printable(text), file=sys.stderr, flush=True)


class Notifier:
    """
    Parameters:
      url       : where to send; https, or http for this machine only. Redirects are not followed.
      shape     : "json" for the summary itself, or the text that "slack", "discord" or "ntfy" accept.
      every     : least seconds between two messages.
      name      : sent along, to tell several servers apart.
      addresses : also send up to three client addresses for each kind of attack.
      timeout   : seconds to wait for the receiver.
      tell      : called with a line of text when sending fails, and when it works again.
    """

    def __init__(self, url: str, shape: str = "json", every: float = DEFAULT_EVERY, name: str = "",
                 addresses: bool = False, timeout: float = 10.0, tell: Callable[[str], None] = _to_stderr):
        if shape not in _RENDER:
            raise ValueError(f"unknown shape {shape!r}: expected {', '.join(SHAPES)}")
        if not 1 <= every <= 86_400:
            raise ValueError("--notify-every must be between 1 second and a day")
        self._url, self._host = check_url(url), urlsplit(url).hostname
        self._kind, self._render = _RENDER[shape]
        self.every, self.timeout = every, timeout
        self._name, self._addresses, self._tell = printable(name)[:60], addresses, tell
        handlers: List[Any] = [_NoRedirect]
        if url.startswith("http:"):             # nothing on this machine is reached through a proxy
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)
        self._changed = threading.Condition()
        self._batch: Optional[_Batch] = None
        self._not_before = 0.0
        self._closing = False
        self._failures = 0
        self.sent = 0                           # messages
        self._thread = threading.Thread(target=self._run, name="sentineld-notify", daemon=True)
        self._thread.start()

    def __enter__(self) -> "Notifier":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def add(self, alert: Dict[str, Any]) -> None:
        """Count an alert in. Returns at once."""
        with self._changed:
            if self._batch is None:
                self._batch = _Batch()
                self._not_before = max(self._not_before, time.monotonic() + min(_GATHER, self.every))
                self._changed.notify()
            self._batch.add(alert)

    def close(self) -> None:
        """Try to send what is left, once, and say so if that did not work."""
        with self._changed:
            self._closing = True
            self._changed.notify()
        self._thread.join(self.timeout + 1)
        with self._changed:
            left = self._batch.total if self._batch else 0
        if self._thread.is_alive():
            self._tell("warning: the last notification may not have arrived, no answer in time")
        elif left:
            self._tell(f"warning: {_plural(left, 'alert was', 'alerts were')} not sent to {self._host}")

    # -- in the sending thread ---------------------------------------------- #

    def _run(self) -> None:
        while True:
            batch = self._next()
            if batch is None:
                return
            try:
                self._send(batch)
            except _Failed as exc:
                if self._put_back(batch, exc):
                    return
            except Exception as exc:            # whatever it is, the watch goes on, and so does this
                if self._put_back(batch, _Failed(type(exc).__name__)):
                    return
            else:
                self._arrived()

    def _next(self) -> Optional[_Batch]:
        """The batch to send, when it is time for it; None at the end."""
        with self._changed:
            while True:
                wait = self._not_before - time.monotonic()
                if self._batch is not None and (wait <= 0 or self._closing):
                    batch, self._batch = self._batch, None
                    return batch
                if self._closing:
                    return None
                self._changed.wait(wait if self._batch is not None else None)

    def _send(self, batch: _Batch) -> None:
        request = urllib.request.Request(self._url, self._render(_summary(batch, self._name, self._addresses)),
                                         {"Content-Type": self._kind, "User-Agent": "sentineld"}, method="POST")
        try:
            with self._opener.open(request, timeout=self.timeout):
                pass                            # what the receiver says to a success is of no interest
        except urllib.error.HTTPError as exc:
            with exc:
                asked = exc.headers.get("Retry-After", "")
            hint = " (redirects are not followed)" if 300 <= exc.code < 400 else ""
            raise _Failed(f"HTTP {exc.code}{hint}", float(asked) if re.fullmatch(r"[0-9]{1,6}", asked) else 0.0) from None
        except urllib.error.URLError as exc:
            raise _Failed(str(exc.reason) or type(exc.reason).__name__) from None
        except (OSError, http.client.HTTPException) as exc:     # their text may repeat the URL or the answer
            raise _Failed(type(exc).__name__) from None

    def _put_back(self, batch: _Batch, failed: _Failed) -> bool:
        """Keep the alerts for the next message; True if there will be none."""
        self._failures += 1
        wait = max(self.every, min(_LONGEST_WAIT, max(failed.wait, self.every * 2 ** min(self._failures - 1, 10))))
        with self._changed:
            if self._batch is not None:
                batch.merge(self._batch)
            self._batch = batch
            self._not_before = time.monotonic() + wait
            closing = self._closing
        if self._failures == 1:                 # not again and again
            self._tell(f"warning: notification failed ({self._host}: {str(failed)[:200]})"
                       + ("" if closing else f"; the watch goes on, next try in {wait:.0f} s"))
        return closing

    def _arrived(self) -> None:
        self.sent += 1
        if self._failures:
            self._tell(f"note: notifications to {self._host} work again")
        self._failures = 0
        with self._changed:
            self._not_before = time.monotonic() + self.every
