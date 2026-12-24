"""
Access-log analyzer — find automated reconnaissance and attack traffic in
web-server logs (Apache/Nginx Common & Combined formats).

It flags four things:

  1. Automation user-agents  : library clients and headless browsers that
                               scrapers / scanners commonly ship with.
  2. Attack payloads         : requests whose path/query trips the signature
                               engine.
  3. High-rate probing       : a single IP making many requests in a short
                               window (burst scanning).
  4. Enumeration spread      : a single IP touching many distinct paths and
                               generating lots of 404s (fuzzing/brute-forcing).

Everything is computed from logs you already have. No network traffic is
generated.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, List, Optional

from .signatures import Finding, Severity, scan_payload, scan_target

# Combined Log Format:
# 127.0.0.1 - - [10/Oct/2026:13:55:36 +0300] "GET /x?y=1 HTTP/1.1" 200 1234 "ref" "ua"
_COMBINED = re.compile(
    # The user name may hold spaces: clients choose it (HTTP Basic).
    r'(?P<ip>\S+)\s+\S+\s+\S.{0,300}?\s\[(?P<time>[^\[\]]+)\]\s+(?=")'
    r'"(?P<request>(?:[^"\\]|\\.)*)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>(?:[^"\\]|\\.)*)"\s+"(?P<ua>(?:[^"\\]|\\.)*)")?'
)
# "METHOD target HTTP/x" — the target may hold raw spaces when a client sends them.
_REQUEST = re.compile(r"(?P<method>[A-Za-z]+)\s+(?P<path>\S.*)$")
_PROTOCOL = re.compile(r"HTTP/[\d.]+$")
# Apache/Nginx escape quotes, backslashes and control bytes inside quoted fields.
_LOG_ESCAPE = re.compile(r'\\(?:x([0-9A-Fa-f]{2})|(["\\]))')

_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"

# User-agent substrings that indicate a non-browser automation client. These are
# deliberately generic: they match the default UAs of common HTTP libraries,
# scrapers and headless browsers rather than any single tool.
_AUTOMATION_UA = [
    ("python-requests", Severity.MEDIUM, "Python requests library default UA."),
    ("python-urllib", Severity.MEDIUM, "Python urllib default UA."),
    ("go-http-client", Severity.MEDIUM, "Go net/http default UA."),
    ("curl/", Severity.LOW, "curl client."),
    ("wget/", Severity.LOW, "wget client."),
    ("httpx", Severity.MEDIUM, "httpx / probing client."),
    ("aiohttp", Severity.LOW, "aiohttp client."),
    ("headlesschrome", Severity.HIGH, "Headless Chromium — automated browser (Playwright/Puppeteer)."),
    ("phantomjs", Severity.HIGH, "PhantomJS headless browser."),
    ("sqlmap", Severity.CRITICAL, "sqlmap SQL-injection scanner."),
    ("nikto", Severity.CRITICAL, "Nikto web scanner."),
    ("nuclei", Severity.HIGH, "Nuclei vulnerability scanner."),
    ("ffuf", Severity.HIGH, "ffuf fuzzer."),
    ("gobuster", Severity.HIGH, "gobuster directory brute-forcer."),
    ("masscan", Severity.HIGH, "masscan port scanner."),
    ("nmap", Severity.HIGH, "Nmap scripting engine."),
]

# A missing UA, or the bare generic UA string with no browser build details, is
# a weak-but-notable signal often seen from hand-rolled scrapers.
_BARE_UA = re.compile(r"^mozilla/5\.0$", re.IGNORECASE)


@dataclass
class LogEvent:
    ip: str
    time: Optional[datetime]
    method: str
    path: str
    status: int
    size: int
    referer: str = ""
    ua: Optional[str] = ""   # None: the log format does not record user-agents
    raw: str = ""


@dataclass
class _IpState:
    times: deque = field(default_factory=deque)
    paths: set = field(default_factory=set)
    status_404: int = 0
    total: int = 0
    attack_hits: int = 0


def _unescape(value: str) -> str:
    return _LOG_ESCAPE.sub(lambda m: chr(int(m[1], 16)) if m[1] else m[2], value)


def _timestamp(text: str) -> Optional[datetime]:
    try:
        return datetime.strptime(text, _TIME_FMT)
    except ValueError:
        pass
    try:                        # nginx $time_iso8601; Python 3.9 does not know "Z"
        ts = datetime.fromisoformat(re.sub(r"[zZ]$", "+00:00", text))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def parse_line(line: str) -> Optional[LogEvent]:
    """Parse one Combined/Common log line into a :class:`LogEvent`, or None.

    A malformed request line (e.g. a TLS handshake sent to an HTTP port) still
    yields an event, with an empty ``method`` and the raw text as ``path``.
    """
    m = _COMBINED.match(line.strip())
    if not m:
        return None
    gd = m.groupdict()
    ts = _timestamp(gd["time"])
    try:
        size = int(gd["size"]) if gd["size"] not in ("-", None) else 0
    except ValueError:
        size = 0
    request = _unescape(gd["request"])
    rm = _REQUEST.match(request)
    path = rm["path"] if rm else request
    if rm:
        path = _PROTOCOL.sub("", path).rstrip()
    return LogEvent(
        ip=gd["ip"],
        time=ts,
        method=rm["method"] if rm else "",
        path=path,
        status=int(gd["status"]),
        size=size,
        referer=_unescape(gd["referer"] or ""),
        ua=None if gd["ua"] is None else _unescape(gd["ua"]),
        raw=line.rstrip("\n"),
    )


class LogAnalyzer:
    """
    Stateful analyzer. Feed it lines (or events); it accumulates per-IP state and
    returns findings. Thresholds are configurable.

    >>> a = LogAnalyzer()
    >>> findings = a.feed_lines(open("access.log"))
    >>> report = a.summary()
    """

    def __init__(
        self,
        burst_window_seconds: int = 60,
        burst_threshold: int = 100,
        enum_distinct_paths: int = 50,
        enum_404_threshold: int = 30,
        max_paths: int = 10_000,
    ):
        self.burst_window = burst_window_seconds
        self.burst_threshold = burst_threshold
        self.enum_distinct_paths = enum_distinct_paths
        self.enum_404_threshold = enum_404_threshold
        self.max_paths = max(max_paths, enum_distinct_paths)     # remembered per address
        self._state: dict[str, _IpState] = defaultdict(_IpState)
        self._emitted_burst: set[str] = set()
        self.findings: List[Finding] = []
        self.parsed_lines = 0
        self.unparsed_lines = 0   # non-blank lines in neither log format

    # -- ingestion --------------------------------------------------------- #

    def feed_lines(self, lines: Iterable[str]) -> List[Finding]:
        new: List[Finding] = []
        for line in lines:
            ev = parse_line(line)
            if ev is not None:
                self.parsed_lines += 1
                new += self.feed_event(ev)
            elif line.strip():
                self.unparsed_lines += 1
        return new

    def feed_event(self, ev: LogEvent) -> List[Finding]:
        new: List[Finding] = []
        st = self._state[ev.ip]
        st.total += 1
        if len(st.paths) < self.max_paths:
            st.paths.add(ev.path.split("?", 1)[0])
        if ev.status == 404:
            st.status_404 += 1

        new += self._check_user_agent(ev)
        new += self._check_payloads(ev, st)
        new += self._check_burst(ev, st)
        self.findings += new
        return new

    def _check_user_agent(self, ev: LogEvent) -> List[Finding]:
        ua_l = (ev.ua or "").lower()
        for needle, sev, desc in _AUTOMATION_UA:
            if needle in ua_l:
                return [self._find(ev, "recon", f"automation_ua:{needle}", sev, f"{desc} (UA={ev.ua!r})")]
        # Servers log an absent header as "-".
        if ev.ua is not None and (ev.ua in ("", "-") or _BARE_UA.match(ev.ua)):
            return [self._find(ev, "recon", "bare_or_missing_ua", Severity.LOW,
                               "Missing or bare 'Mozilla/5.0' UA — common for scripted clients.")]
        return []

    def _check_payloads(self, ev: LogEvent, st: _IpState) -> List[Finding]:
        """Attack signatures in path/query, referer or user-agent."""
        new: List[Finding] = []
        if not ev.method and ev.path not in ("", "-"):
            new.append(self._find(ev, "recon", "malformed_request", Severity.LOW,
                                  "Request line is not valid HTTP — protocol probe or fuzzer."))
        for where, value in (("path", ev.path), ("referer", ev.referer), ("user-agent", ev.ua)):
            if not value or value == "-":
                continue
            for f in (scan_target if where == "path" else scan_payload)(value, where):
                # Raw bytes in a malformed line are not evasion of anything.
                if where == "path" and not ev.method and f.category == "evasion":
                    continue
                st.attack_hits += 1
                f.evidence = f.evidence or value[:120]
                f.tags = f.tags + [f"ip:{ev.ip}"]
                new.append(f)
        return new

    def _check_burst(self, ev: LogEvent, st: _IpState) -> List[Finding]:
        """Report each address once, when its requests in the window reach the threshold."""
        if ev.time is None:
            return []
        st.times.append(ev.time)
        cutoff = ev.time.timestamp() - self.burst_window
        while st.times and st.times[0].timestamp() < cutoff:
            st.times.popleft()
        if len(st.times) < self.burst_threshold or ev.ip in self._emitted_burst:
            return []
        self._emitted_burst.add(ev.ip)
        return [self._find(ev, "recon", "request_burst", Severity.HIGH,
                           f"{len(st.times)} requests from {ev.ip} within "
                           f"{self.burst_window}s — burst scanning.")]

    # -- reporting --------------------------------------------------------- #

    def summary(self) -> List[Finding]:
        """Return the de-duplicated findings plus the cumulative per-IP ones
        (enumeration spread), highest severity first. Safe to call repeatedly."""
        unique: dict[tuple, Finding] = {}
        for f in self.findings:
            unique.setdefault((f.category, f.technique, f.where, f.evidence, tuple(f.tags)), f)
        report = list(unique.values())
        for ip in self._state:
            report += self.aggregates(ip)
        report.sort(key=lambda f: f.severity, reverse=True)
        return report

    def aggregates(self, ip: str) -> List[Finding]:
        """What the requests of one address add up to so far."""
        st, out = self._state.get(ip), []
        if st and len(st.paths) >= self.enum_distinct_paths:
            out.append(Finding(
                "recon", "path_enumeration", Severity.MEDIUM,
                f"{ip} touched {len(st.paths)} distinct paths — directory/endpoint enumeration.",
                where="aggregate", evidence=ip, tags=[f"ip:{ip}"],
            ))
        if st and st.status_404 >= self.enum_404_threshold:
            out.append(Finding(
                "recon", "fuzzing_404s", Severity.MEDIUM,
                f"{ip} produced {st.status_404} × 404 — brute-force/fuzzing pattern.",
                where="aggregate", evidence=ip, tags=[f"ip:{ip}"],
            ))
        return out

    def forget(self, ip: str) -> None:
        """Drop everything remembered about an address."""
        self._state.pop(ip, None)
        self._emitted_burst.discard(ip)

    def top_offenders(self, n: int = 10) -> List[tuple[str, int]]:
        """Return the n IPs with the most attack-signature hits."""
        ranked = sorted(
            ((ip, st.attack_hits) for ip, st in self._state.items() if st.attack_hits),
            key=lambda t: t[1], reverse=True,
        )
        return ranked[:n]

    # -- internal ---------------------------------------------------------- #

    @staticmethod
    def _find(ev: LogEvent, category: str, technique: str, sev: Severity, desc: str) -> Finding:
        return Finding(category, technique, sev, desc,
                       where=ev.ip, evidence=ev.path[:120], tags=[f"ip:{ev.ip}"])
