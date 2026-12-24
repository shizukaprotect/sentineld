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
from datetime import datetime
from typing import Iterable, List, Optional

from .signatures import Finding, Severity, scan_payload

# Combined Log Format:
# 127.0.0.1 - - [10/Oct/2026:13:55:36 +0300] "GET /x?y=1 HTTP/1.1" 200 1234 "ref" "ua"
_COMBINED = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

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
    ua: str = ""
    raw: str = ""


@dataclass
class _IpState:
    times: deque = field(default_factory=deque)
    paths: set = field(default_factory=set)
    status_404: int = 0
    total: int = 0
    attack_hits: int = 0


def parse_line(line: str) -> Optional[LogEvent]:
    """Parse one Combined/Common log line into a :class:`LogEvent`, or None."""
    m = _COMBINED.match(line.strip())
    if not m:
        return None
    gd = m.groupdict()
    try:
        ts = datetime.strptime(gd["time"], _TIME_FMT)
    except (ValueError, KeyError):
        ts = None
    try:
        size = int(gd["size"]) if gd["size"] not in ("-", None) else 0
    except ValueError:
        size = 0
    return LogEvent(
        ip=gd["ip"],
        time=ts,
        method=gd["method"],
        path=gd["path"],
        status=int(gd["status"]),
        size=size,
        referer=gd.get("referer") or "",
        ua=gd.get("ua") or "",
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
    ):
        self.burst_window = burst_window_seconds
        self.burst_threshold = burst_threshold
        self.enum_distinct_paths = enum_distinct_paths
        self.enum_404_threshold = enum_404_threshold
        self._state: dict[str, _IpState] = defaultdict(_IpState)
        self._emitted_burst: set[str] = set()
        self.findings: List[Finding] = []

    # -- ingestion --------------------------------------------------------- #

    def feed_lines(self, lines: Iterable[str]) -> List[Finding]:
        new: List[Finding] = []
        for line in lines:
            ev = parse_line(line)
            if ev is not None:
                new += self.feed_event(ev)
        return new

    def feed_event(self, ev: LogEvent) -> List[Finding]:
        new: List[Finding] = []
        st = self._state[ev.ip]
        st.total += 1
        st.paths.add(ev.path.split("?", 1)[0])
        if ev.status == 404:
            st.status_404 += 1

        # 1. automation UA
        ua_l = ev.ua.lower()
        for needle, sev, desc in _AUTOMATION_UA:
            if needle in ua_l:
                new.append(self._find(ev, "recon", f"automation_ua:{needle}", sev,
                                      f"{desc} (UA={ev.ua!r})"))
                break
        else:
            if not ev.ua or _BARE_UA.match(ev.ua):
                new.append(self._find(ev, "recon", "bare_or_missing_ua", Severity.LOW,
                                      "Missing or bare 'Mozilla/5.0' UA — common for scripted clients."))

        # 2. payload in path/query
        for f in scan_payload(ev.path, where="path"):
            st.attack_hits += 1
            f.evidence = f.evidence or ev.path[:120]
            f.tags = f.tags + [f"ip:{ev.ip}"]
            new.append(f)

        # 3. burst detection
        if ev.time is not None:
            st.times.append(ev.time)
            cutoff = ev.time.timestamp() - self.burst_window
            while st.times and st.times[0].timestamp() < cutoff:
                st.times.popleft()
            if len(st.times) >= self.burst_threshold and ev.ip not in self._emitted_burst:
                self._emitted_burst.add(ev.ip)
                new.append(self._find(ev, "recon", "request_burst", Severity.HIGH,
                                      f"{len(st.times)} requests from {ev.ip} within "
                                      f"{self.burst_window}s — burst scanning."))

        self.findings += new
        return new

    # -- reporting --------------------------------------------------------- #

    def summary(self) -> List[Finding]:
        """Finalise cumulative per-IP findings (enumeration spread) and return
        the full de-duplicated finding list, highest severity first."""
        for ip, st in self._state.items():
            if len(st.paths) >= self.enum_distinct_paths:
                self.findings.append(Finding(
                    "recon", "path_enumeration", Severity.MEDIUM,
                    f"{ip} touched {len(st.paths)} distinct paths — directory/endpoint enumeration.",
                    where="aggregate", evidence=ip, tags=[f"ip:{ip}"],
                ))
            if st.status_404 >= self.enum_404_threshold:
                self.findings.append(Finding(
                    "recon", "fuzzing_404s", Severity.MEDIUM,
                    f"{ip} produced {st.status_404} × 404 — brute-force/fuzzing pattern.",
                    where="aggregate", evidence=ip, tags=[f"ip:{ip}"],
                ))
        self.findings.sort(key=lambda f: f.severity, reverse=True)
        return self.findings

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
