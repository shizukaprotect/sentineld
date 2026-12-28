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
from typing import Any, BinaryIO, Callable, Dict, Iterator, List, Tuple

from .correlation import CorrelationWatch
from .log_analyzer import LogAnalyzer
from .log_formats import is_heading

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
      thresholds   : passed to :class:`LogAnalyzer`, as are ``trusted_proxies``
                     and ``log_format``.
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
            self.unparsed_lines += not is_heading(line)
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
    rotated or truncated is opened again from its beginning, after the rest of the old
    one. A log whose columns are named by a heading (IIS) yields that heading first."""
    fh = open(path, "rb")
    try:
        if not from_start:
            _to_end(fh)
            heading = heading_before(fh)
            if heading:
                yield heading
        rest, fresh = b"", None
        while True:
            chunk = read_written(fh, 65536)
            if chunk:
                *lines, rest = (rest + chunk).split(b"\n")
                for line in lines:
                    yield line.decode("utf-8", "replace")
                if len(rest) > _MAX_LINE:       # no newline in sight: do not hoard it
                    yield rest.decode("utf-8", "replace")
                    rest = b""
                continue
            if fresh:                           # the old file was read once more, to its end
                if rest:
                    yield rest.decode("utf-8", "replace")
                fh.close()
                fh, fresh, rest = fresh, None, b""
                continue
            if stop():
                return
            if _was_replaced(path, fh):
                try:
                    fresh = open(path, "rb")
                except FileNotFoundError:       # rotated again at this very moment
                    pass
                continue
            time.sleep(poll)
    finally:
        fh.close()
        if fresh:
            fresh.close()


# IIS makes a log longer in advance, and fills what is not written yet with NUL bytes. The end of
# such a file is where the filling starts: whoever waits behind it misses what is written into it.

def read_written(fh: BinaryIO, size: int) -> bytes:
    """Like ``fh.read(size)``, but stops where the filling starts. Filling with something
    behind it, as after a crash, is skipped."""
    start = fh.tell()
    chunk = fh.read(size)
    written = chunk.rstrip(b"\0")
    if len(written) == len(chunk):
        return chunk
    if not written:
        while chunk:
            behind = chunk.lstrip(b"\0")
            if behind:
                fh.seek(-len(behind), os.SEEK_CUR)
                return read_written(fh, size)
            chunk = fh.read(65536)
    fh.seek(start + len(written))
    return written


def _to_end(fh: BinaryIO) -> None:
    end = fh.seek(0, os.SEEK_END)
    while end > 0:
        start = max(0, end - 65536)
        fh.seek(start)
        written = fh.read(end - start).rstrip(b"\0")
        if written:
            fh.seek(start + len(written))
            return
        end = start
    fh.seek(0)


def heading_before(fh: BinaryIO) -> str:
    """The last ``#Fields:`` line before the current position, or "". Restarting IIS with
    other columns writes a new one, so it is looked for backwards. The position is kept."""
    here, mark, found = fh.tell(), b"#Fields:", ""
    fh.seek(0)
    if fh.read(1) == b"#":                      # no other log starts like this
        end = here
        while end > 0 and not found:
            start = max(0, end - 65536)
            fh.seek(start)
            block = fh.read(min(end - start + len(mark), here - start))     # overlaps: the mark may be cut in two
            at = len(block)
            while not found:
                at = block.rfind(mark, 0, at)
                if at < 0:
                    break
                fh.seek(max(0, start + at - 1))
                if start + at == 0 or fh.read(1) == b"\n":      # at the start of a line
                    fh.seek(start + at)
                    found = fh.readline(_MAX_LINE).decode("utf-8", "replace").rstrip("\r\n")
            end = start
    fh.seek(here)
    return found


def _was_replaced(path: str, fh) -> bool:
    try:
        now = os.stat(path)
    except OSError:
        return False            # between the two steps of a rotation; keep waiting
    opened = os.fstat(fh.fileno())
    if (now.st_ino, now.st_dev) != (opened.st_ino, opened.st_dev):
        return now.st_size > 0  # a server writes to the old file until it is told to open the new one
    return now.st_size < fh.tell()
