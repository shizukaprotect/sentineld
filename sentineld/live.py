"""
Continuous log analysis: alerts as lines arrive, with bounded memory.

:class:`~sentineld.log_analyzer.LogAnalyzer` reports on a finished log and keeps
everything it saw. This module is for a log that never ends:

    from sentineld.live import LiveAnalyzer, follow

    live = LiveAnalyzer()
    for line in follow("/var/log/nginx/access.log"):
        for alert in live.feed(line):
            print(alert["severity"], alert["ip"], alert["technique"])
"""

from __future__ import annotations

import os
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Tuple

from .correlation import CorrelationWatch
from .log_analyzer import LogAnalyzer

_MAX_LINE = 1_000_000


@dataclass
class _Source:
    seen: float = 0.0
    alerted: Dict[Tuple[str, str], float] = field(default_factory=dict)


class LiveAnalyzer:
    """
    Feed it lines; each call returns the new alerts as dictionaries.

    Parameters:
      max_sources  : addresses remembered at once; the longest unseen go first.
      idle_after   : seconds of silence after which an address starts afresh, so
                     that a visitor's pages do not add up over days. Refused
                     logins are kept for ``login_window_seconds`` instead.
      repeat_after : seconds before the same technique from the same address is
                     reported again.
      thresholds   : passed to :class:`LogAnalyzer`, as is ``trusted_proxies``.
    """

    def __init__(self, max_sources: int = 20_000, idle_after: float = 1800.0, repeat_after: float = 300.0, **thresholds):
        self._analyzer = LogAnalyzer(**thresholds)
        self._sources: "OrderedDict[str, _Source]" = OrderedDict()
        self.max_sources = max(1, max_sources)
        self.idle_after, self.repeat_after = idle_after, repeat_after
        self.parsed_lines = self.unparsed_lines = 0

    @property
    def correlations(self) -> CorrelationWatch:
        return self._analyzer.correlations

    def feed(self, line: str) -> List[Dict[str, Any]]:
        ev = self._analyzer.parse(line)
        if ev is None:
            self.unparsed_lines += bool(line.strip())
            return []
        self.parsed_lines += 1
        now = ev.time.timestamp() if ev.time else time.time()
        source = self._touch(ev.ip, now)
        findings = self._analyzer.feed_event(ev) + self._analyzer.aggregates(ev.ip)
        self._analyzer.findings.clear()
        alerts = []
        for f in findings:
            key = (f.category, f.technique)
            last = source.alerted.get(key)
            if last is not None and 0 <= now - last < self.repeat_after:
                continue
            source.alerted[key] = now
            alerts.append({
                "time": ev.time.isoformat() if ev.time else None,
                "ip": ev.ip if f"ip:{ev.ip}" in f.tags else "-",        # "-": about many addresses
                "severity": f.severity.name,
                "category": f.category, "technique": f.technique, "description": f.description,
                "where": f.where, "evidence": f.evidence, "status": ev.status,
            })
        return alerts

    def _touch(self, ip: str, now: float) -> _Source:
        source = self._sources.get(ip)
        if source is not None and now - source.seen > self.idle_after:
            self._forget(ip)
            source = None
        if source is None:
            source = self._sources[ip] = _Source()
            if len(self._sources) > self.max_sources:
                self._forget(next(iter(self._sources)))
        source.seen = max(source.seen, now)
        self._sources.move_to_end(ip)
        return source

    def _forget(self, ip: str) -> None:
        self._sources.pop(ip, None)
        self._analyzer.forget(ip)


def follow(path: str, from_start: bool = False, poll: float = 0.5,
           stop: Callable[[], bool] = lambda: False) -> Iterator[str]:
    """Yield lines as they are added to *path*, like ``tail -F``: a file that was
    rotated or truncated is opened again from its beginning."""
    fh = open(path, "rb")
    try:
        if not from_start:
            fh.seek(0, os.SEEK_END)
        rest = b""
        while True:
            chunk = fh.read(65536)
            if chunk:
                *lines, rest = (rest + chunk).split(b"\n")
                for line in lines:
                    yield line.decode("utf-8", "replace")
                if len(rest) > _MAX_LINE:       # no newline in sight: do not hoard it
                    yield rest.decode("utf-8", "replace")
                    rest = b""
                continue
            if stop():
                return
            if _was_replaced(path, fh):
                if rest:
                    yield rest.decode("utf-8", "replace")
                fh.close()
                fh, rest = open(path, "rb"), b""
                continue
            time.sleep(poll)
    finally:
        fh.close()


def _was_replaced(path: str, fh) -> bool:
    try:
        now = os.stat(path)
    except OSError:
        return False            # between the two steps of a rotation; keep waiting
    opened = os.fstat(fh.fileno())
    return (now.st_ino, now.st_dev) != (opened.st_ino, opened.st_dev) or now.st_size < fh.tell()
