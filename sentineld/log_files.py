"""
Several logs as one: rotated, compressed, or written side by side by several servers.

    from sentineld import LogAnalyzer
    from sentineld.log_files import LogFiles

    analyzer = LogAnalyzer()
    logs = LogFiles(["access.log", "access.log.1", "access.log.2.gz"])
    analyzer.feed_events(logs.events(analyzer.parser))
    print(logs.problems)

The requests come in the order of their times, whatever the order of the names. That matters:
a burst or slow password guessing is a question of what happened within which time. Of each
file only the line at hand is in memory, and a file is opened when its first request is due.

gzip, bzip2 and xz are recognised by content, not by name. A small file can unpack to
something endless, so unpacking stops at ``max_size`` bytes, or earlier if a file grows more
than ``max_ratio`` times, which no log does. What was left out is named in ``problems``.
"""

from __future__ import annotations

import bz2
import glob
import gzip
import heapq
import lzma
import os
import re
import stat
import zlib
from datetime import datetime
from typing import Any, BinaryIO, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from .log_analyzer import LogEvent
from .log_formats import is_heading

Parse = Callable[[str], Optional[LogEvent]]

MAX_SIZE = 20_000_000_000
MAX_RATIO = 300
_RATIO_FROM = 64_000_000        # smaller than this, nobody minds
_XZ_MEMORY = 128 * 1024 * 1024  # a file may ask for gigabytes; "xz -9" needs half of this
_CHUNK = 65536
_MAX_LINE = 1_000_000
_FIRST_LINES = 1000             # to look for a time in


class _Counted:
    """A file that knows how much was read from it, also if it is a pipe."""

    def __init__(self, fh: BinaryIO):
        self._fh, self.size = fh, 0

    def read(self, size: int = -1) -> bytes:
        data = self._fh.read(size)
        self.size += len(data)
        return data


class _XZ:
    """Like lzma.open(), but with a limit on memory."""

    def __init__(self, fh: Any):
        self._fh, self._data = fh, b""
        self._xz: Optional[lzma.LZMADecompressor] = None

    def read(self, size: int) -> bytes:
        while True:
            if self._xz is None or self._xz.needs_input:
                self._data = self._data or self._fh.read(_CHUNK)
                if not self._data:
                    if self._xz is None:
                        return b""
                    raise EOFError("the file ends too early")
            if self._xz is None:                # files can be joined, with zeros in between
                self._data = self._data.lstrip(b"\0")
                if not self._data:
                    continue
                self._xz = lzma.LZMADecompressor(memlimit=_XZ_MEMORY)
            out = self._xz.decompress(self._data, size)
            self._data = b""
            if self._xz.eof:
                self._data, self._xz = self._xz.unused_data, None
            if out:
                return out


_PACKED: Tuple[Tuple[bytes, Callable[[Any], Any]], ...] = (
    (b"\x1f\x8b", lambda fh: gzip.GzipFile(fileobj=fh)),
    (b"BZh", bz2.BZ2File),
    (b"\xfd7zXZ\0", _XZ),
)
_ZSTD = b"\x28\xb5\x2f\xfd"


def expand(names: Iterable[str]) -> List[str]:
    """The files that are meant, each once. ``*``, ``?`` and ``[]`` are resolved, for shells that do not."""
    found: Dict[Tuple[int, int], str] = {}
    for name in names:
        matches = [name]
        if not os.path.lexists(name) and glob.has_magic(name):
            matches = [m for m in glob.glob(name) if os.path.isfile(m)]
            if not matches:
                raise FileNotFoundError(f"no file matches {name}")
        for match in matches:
            info = os.stat(match)
            # Windows gives no number for some file systems; then the name has to do.
            found.setdefault((info.st_dev, info.st_ino) if info.st_ino else (0, hash(os.path.abspath(match))), match)
    return sorted(found.values(), key=_age)


def _age(name: str) -> Tuple[str, int, str]:
    """Sorts access.log.10.gz before access.log.2.gz, access.log.1 and access.log. Only for files
    without times; the others go by those."""
    m = re.search(r"\.(\d{1,6})(?:\.(?:gz|bz2|xz))?$", name)
    return (name[:m.start()], -int(m[1]), name) if m else (name, 0, name)


class LogFiles:
    """The requests of one or more logs, oldest first."""

    def __init__(self, names: Iterable[str], max_size: int = MAX_SIZE, max_ratio: int = MAX_RATIO):
        self.paths = expand(names)
        self.max_size, self.max_ratio = max_size, max_ratio
        self.problems: List[str] = []           # what could not be read to its end
        if len(self.paths) > 1:
            for path in self.paths:
                if not stat.S_ISREG(os.stat(path).st_mode):
                    raise ValueError(f"{path} is not an ordinary file, and only those can be read together")

    def events(self, parser: Callable[[], Parse]) -> Iterator[Optional[LogEvent]]:
        """
        Every request, and None for a line in an unknown format. *parser* makes a new function
        that reads lines, for each file: in IIS logs, a line depends on the ones before it.
        """
        if len(self.paths) == 1:                # may be a pipe, which can be read only once
            yield from self._events(self.paths[0], parser())
            return
        waiting = [(self._first_time(path, parser()), i) for i, path in enumerate(self.paths)]
        heapq.heapify(waiting)
        # (time of the next request, number of the file, the request, those after it)
        files: List[Tuple[float, int, Optional[LogEvent], Iterator[Optional[LogEvent]]]] = []
        while files or waiting:
            if waiting and (not files or waiting[0][0] <= files[0][0]):
                due, i = heapq.heappop(waiting)
                rest = self._events(self.paths[i], parser())
                self._push(files, due, i, rest)
                continue
            due, i, event, rest = heapq.heappop(files)
            yield event
            self._push(files, due, i, rest)

    @staticmethod
    def _push(files: list, due: float, i: int, rest: Iterator[Optional[LogEvent]]) -> None:
        """Queue the next request of a file. One without a time goes right after the one before it."""
        for event in rest:
            time = event.time if event is not None else None
            heapq.heappush(files, (time.timestamp() if time else due, i, event, rest))
            return

    def _first_time(self, path: str, parse: Parse) -> float:
        problems = len(self.problems)
        first: Optional[datetime] = None
        for _, event in zip(range(_FIRST_LINES), self._events(path, parse)):
            if event is not None and event.time is not None:
                first = event.time
                break
        del self.problems[problems:]            # they will come up again when the file is read
        return first.timestamp() if first else float("-inf")

    def _events(self, path: str, parse: Parse) -> Iterator[Optional[LogEvent]]:
        for line in self._lines(path):
            event = parse(line)
            if event is not None or not is_heading(line):
                yield event

    def _lines(self, path: str) -> Iterator[str]:
        """The lines of a file. A line without end is cut, so that it does not fill the memory."""
        rest, cutting = b"", False
        for chunk in self._chunks(path):
            *lines, rest = (rest + chunk).split(b"\n")
            for line in lines:
                if not cutting:
                    yield line.decode("utf-8", "replace")
                cutting = False
            if len(rest) > _MAX_LINE:
                if not cutting:
                    yield rest[:_MAX_LINE].decode("utf-8", "replace")
                rest, cutting = b"", True
        if rest and not cutting:
            yield rest.decode("utf-8", "replace")

    def _chunks(self, path: str) -> Iterator[bytes]:
        with open(path, "rb") as fh:
            magic = fh.peek(6)
            if magic.startswith(_ZSTD):
                self.problems.append(f"{path} is packed with zstd, which is not supported; use: zstdcat FILE | sentineld logs -")
                return
            unpack = next((u for start, u in _PACKED if magic.startswith(start)), None)
            if unpack is None:
                yield from iter(lambda: fh.read(_CHUNK), b"")
                return
            packed, size = _Counted(fh), 0
            source = unpack(packed)
            try:
                for chunk in iter(lambda: source.read(_CHUNK), b""):
                    size += len(chunk)
                    if size > self.max_size or size > _RATIO_FROM and size > self.max_ratio * packed.size:
                        self.problems.append(f"{path} unpacks to more than a log should; only its first {size // 1_000_000} MB were "
                                             "read. If it is genuine, unpack it yourself")
                        return
                    yield chunk
            except (EOFError, OSError, lzma.LZMAError, zlib.error) as exc:
                self.problems.append(f"{path} is damaged or incomplete, and was read only in part: {exc}")
