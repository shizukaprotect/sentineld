"""
Access-log analyzer — find automated reconnaissance and attack traffic in
web-server logs. The formats of the usual servers, proxies, load balancers and CDNs are
recognised by themselves; see "Log formats" in the README.

It flags five things, and whatever rules of your own you add:

  1. Automation user-agents  : library clients and headless browsers that
                               scrapers / scanners commonly ship with.
  2. Attack payloads         : requests whose path/query trips the signature
                               engine.
  3. High-rate probing       : a single IP making many requests in a short
                               window (burst scanning).
  4. Enumeration spread      : a single IP touching many distinct paths and
                               generating lots of 404s (fuzzing/brute-forcing).
  5. Password guessing       : refused logins piling up from one address, or
                               from many addresses at once, over hours. Where the
                               status does not say so, answers that look like refusals.

Everything is computed from logs you already have. No network traffic is
generated.
"""

from __future__ import annotations

import functools
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from .correlation import Correlation, CorrelationWatch
from .exceptions import IgnoreList
from .line_format import LineFormat
from .log_formats import (
    Network, W3CReader, bare_address, client_address, is_address, is_heading, parse_balancer, parse_json,
    parse_networks, parse_time, split_balancer_request, split_request,
)
from .login_answers import AnswerWatch
from .logins import LoginWatch, outcome
from .period import Period
from .scoring import DEFAULT_SENSITIVITY, check_settings, score_findings
from .sigma import Rule
from .signatures import Finding, Severity, scan_payload, scan_target
from .text_formats import parse_text, unescape_haproxy, unwrap

# Combined Log Format:
# 127.0.0.1 - - [10/Oct/2026:13:55:36 +0300] "GET /x?y=1 HTTP/1.1" 200 1234 "ref" "ua"
_COMBINED = re.compile(
    # The user name may hold spaces: clients choose it (HTTP Basic). Headers end at 8 KB.
    r'(?P<ip>\S+)\s+(?P<ident>\S+)\s.{0,8200}?\s\[(?P<time>[^\[\]]+)\]\s+(?=")'
    r'"(?P<request>(?:[^"\\]|\\.)*)"\s+'
    r'(?P<status>\d{3}|-(?=\s+-))\s+(?P<size>\S+)'          # "- -": Traefik, for a visitor who left
    r'(?:\s+"(?P<referer>(?:[^"\\]|\\.)*)"\s+"(?P<ua>(?:[^"\\]|\\.)*)"(?=\s|$))?'
)
# The same from a server that writes a visitor's quotes as they came. The status is still the
# server's if there are no spaces in the address, since it could not contain a status then.
_UNESCAPED = re.compile(
    r'(?P<ip>\S+)\s+(?P<ident>\S+)\s.{0,300}?\s\[(?P<time>[^\[\]]{1,60})\]\s+"'
    r'(?P<request>.*?)"\s+(?P<status>\d{3})\s+(?P<size>\d+|-)(?=\s|$)')
_WITHOUT_SPACES = re.compile(r"\S+ \S+ HTTP/[\d.]+$")
# If the server lets spaces pass too, a line may have two of these.
_STATUS_AGAIN = re.compile(r' HTTP/[\d.]+"\s+\d{3}\s+(?:\d+|-)(?:\s|$)')
_MORE_FIELDS = re.compile(r'(?:\s+(?:"(?:[^"\\]|\\.)*"(?=\s|$)|[^\s"]\S*))*\s*$')
_UNESCAPED_HEADERS = re.compile(r'\s+"(.*?)"\s+"(.*)')
_NAME_AND_COLON = re.compile(r"(?!unix:$)\S*[^:\s]:$")        # not an address such as 2001:db8::
# Several addresses in front: X-Forwarded-For, logged in place of the client's address.
_ADDRESS_LIST = re.compile(r"((?:[^\s,]+,\s*)+)([^\s,]+)\s")
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}$", re.ASCII)
_HOST = re.compile(r"[\w.*-]+(?::\d+)?$|unix:$")
_HAPROXY_TIME = re.compile(r"\[\d\d/\w{3}/[\d:]+\.\d+\]$")
# "option httplog clf" of HAProxy has no headers, and goes on with the client's port.
_HAPROXY_CLF = re.compile(r'\s\d{1,5}\s\d{1,3}\s"?[^\s"]+"?\s"?[^\s"]+"?\s')
# Apache/Nginx escape quotes, backslashes and control bytes inside quoted fields.
_LOG_ESCAPE = re.compile(r'\\(?:x([0-9A-Fa-f]{2})|(["\\]))')

# Nginx's stock "main" format ends with "$http_x_forwarded_for".
_FORWARDED = re.compile(r'\s+"([^"\\]*)"')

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
    challenge: bool = False  # a 401 that asks for credentials; none were refused


@dataclass
class _IpState:
    times: deque                                  # the latest, as many as make a burst
    paths: set = field(default_factory=set)       # their hashes: a path may be very long
    status_404: int = 0
    total: int = 0
    attack_hits: int = 0
    ignored: set = field(default_factory=set)     # sums already counted as ignored


def _unescape(value: str) -> str:
    return _LOG_ESCAPE.sub(lambda m: chr(int(m[1], 16)) if m[1] else m[2], value)


def parse_line(line: str, trusted_proxies: Sequence[Network] = (), w3c: Optional[W3CReader] = None) -> Optional[LogEvent]:
    """Parse one line of an access log, in any format that is recognised by itself, into
    a :class:`LogEvent`, or None.

    IIS and CloudFront name their columns in a ``#Fields:`` line. Pass the same *w3c* for every
    line of a log to have that respected; without it, only the default columns are read.

    A malformed request line (e.g. a TLS handshake sent to an HTTP port) still
    yields an event, with an empty ``method`` and the raw text as ``path``.

    If the line was logged for one of *trusted_proxies* and holds an
    X-Forwarded-For header, ``ip`` is the address that reached the proxy. ``ip`` is "-"
    if the log does not say who the client was, as with Envoy unless its proxies are named.
    """
    text = line.strip().strip("\0")
    w3c = w3c or W3CReader()
    if is_heading(text):
        w3c.heading(text)
        return None
    if text.startswith("{") and not isinstance(w3c, LineFormat):
        parts = parse_json(text)
    elif w3c.reads(text):
        parts = w3c.parse(text)
    else:
        parts = _parse_balancer(text) or _parse_combined(text, w3c) or parse_text(text)
    if parts is None:
        parts = _parse_wrapped(text, w3c)
    if parts is None:
        return None
    forwarded = parts.pop("forwarded", "")
    event = LogEvent(raw=line.rstrip("\n"), **parts)
    if trusted_proxies and forwarded:
        event.ip = _behind_proxies(event.ip, forwarded, trusted_proxies)
    return event


def _behind_proxies(peer: str, forwarded: str, trusted: Sequence[Network]) -> str:
    if peer == "-":                             # not logged, but the last hop is who connected
        forwarded, _, hop = forwarded.rpartition(",")
        peer = bare_address(hop) if is_address(hop) else "-"
    return client_address(peer, forwarded, trusted)


def _parse_wrapped(text: str, w3c: W3CReader) -> Optional[Dict[str, Any]]:
    """A line of an access log behind what syslog, journald, Docker or Kubernetes put in front."""
    time = None
    for _ in range(3):
        inner = unwrap(text)
        if inner is None:
            return None
        text, time = inner[0], inner[1] or time
        if w3c.reads(text):
            parts = w3c.parse(text)
        elif text.startswith("{"):
            parts = parse_json(text)
        else:
            parts = _parse_balancer(text) or _parse_combined(text, w3c) or parse_text(text)
        if parts is not None:
            parts["time"] = parts["time"] or time
            return parts
    return None


# "example.org 203.0.113.9, 10.0.0.1 - -" and 'example.org:80 "203.0.113.9, 10.0.0.1" 10.0.0.2 - -'
_SITE_AND_LIST = re.compile(r'[A-Za-z][\w.-]{0,253}(?::\d{1,5})? (?:(?=[\da-fA-F.:]{2,45}, ?[\da-fA-F.:]{2,45}[, ])|"([\da-fA-F.:, ]{2,400})" (?=[\da-fA-F.:]{2,45} - ))')


def _parse_combined(text: str, reader: W3CReader) -> Optional[Dict[str, Any]]:
    site = _SITE_AND_LIST.match(text)
    parts = _parse_common(text[site.end():] if site else text, reader)
    return {**parts, "forwarded": site[1]} if parts and site and site[1] else parts


def _parse_common(text: str, reader: W3CReader) -> Optional[Dict[str, Any]]:
    m = _COMBINED.match(text)
    as_it_came = m is None
    m = m or _UNESCAPED.match(text)
    if m is None:
        return None
    ip, listed = m["ip"], ""
    if m["ident"] != "-" or not _IPV4.match(ip):
        ip, listed = _client(text, ip, m["ident"], reader)
        if not ip:
            return None
        ip = bare_address(ip)
    parts: Dict[str, Any] = {
        "ip": ip, "time": parse_time(m["time"]), "status": int(m["status"].replace("-", "0")),
        "size": int(m["size"]) if m["size"].isdecimal() else 0,
    }
    if _is_unclear(text, m, as_it_came):
        # The status may be the visitor's. Look at all of the line, and believe none.
        parts["method"], parts["path"] = split_request(text[m.start("request"):])
        return {**parts, "status": 0, "size": 0, "ua": None}
    parts["method"], parts["path"] = split_request(_unescape(m["request"]))
    referer, ua, forwarded = _headers_of(text, m, as_it_came)
    if ua == referer == "" and _HAPROXY_CLF.match(text, m.end()):
        parts["path"], ua = unescape_haproxy(parts["path"]), None
    parts["referer"], parts["ua"] = _unescape(referer), None if ua is None else _unescape(ua)
    parts["forwarded"] = listed or forwarded
    return parts


def _is_unclear(text: str, m: "re.Match[str]", as_it_came: bool) -> bool:
    if as_it_came and not _WITHOUT_SPACES.match(m["request"]):
        return True
    end = m.end("status")
    return text.find(" HTTP/", end) >= 0 and _STATUS_AGAIN.search(text, end) is not None


def _headers_of(text: str, m: "re.Match[str]", as_it_came: bool) -> Tuple[str, Optional[str], str]:
    """(referrer, user agent, X-Forwarded-For)"""
    if not as_it_came and m["ua"] is not None:
        tail = _FORWARDED.match(text, m.end())
        return m["referer"], m["ua"], tail[1] if tail else ""
    size = m.end("size")
    loose = None if _MORE_FIELDS.match(text, size) else _UNESCAPED_HEADERS.match(text, size)
    return (loose[1], loose[2].rstrip('"'), "") if loose else ("", None, "")


def _client(text: str, first: str, second: str, reader: W3CReader) -> Tuple[str, str]:
    """
    (client, X-Forwarded-For) of a line that does not start with "address -", or ("", "") if
    it is in no such format.

    Some logs start with the name of the site, or with a header, and the client comes second.
    A visitor can write an address into either. So of two addresses the first is the client,
    unless an earlier line of this log had something else there.
    """
    if first.endswith(","):
        m = _ADDRESS_LIST.match(text)
        return (m[2] if is_address(m[2]) else "-", m[1].rstrip(", ")) if m else ("-", "")
    if _HAPROXY_TIME.match(second) or _NAME_AND_COLON.match(first):     # HAProxy, Uvicorn
        return "", ""
    if is_address(first) and not (is_address(second) and (reader.host_first or bare_address(first) != first)):
        return first, ""
    if unwrap(text) is not None:
        return "", ""
    if is_address(second):
        reader.host_first = True
        return second, ""
    return (first, "") if second == "-" and _HOST.match(first) else ("", "")


def _parse_balancer(text: str) -> Optional[Dict[str, Any]]:
    parts = parse_balancer(text)
    if parts is not None:
        parts["method"], parts["path"] = split_balancer_request(_unescape(parts.pop("request")))
        parts["ua"] = None if parts["ua"] is None else _unescape(parts["ua"])
    return parts


class LogAnalyzer:
    """
    Stateful analyzer. Feed it lines (or events); it accumulates per-IP state and
    returns findings. Thresholds are configurable, and *ml* also asks the trained model
    about query values (see :mod:`sentineld.ml`). With *score_threshold*, a request
    whose findings add up to it is reported once more, as ``score/request_score``.
    Requests outside of *period* are left out, as if they were not in the log.
    With *log_format* (see :mod:`sentineld.line_format`), lines are read in that format only.

    >>> a = LogAnalyzer()
    >>> findings = a.feed_lines(open("access.log"))
    >>> report = a.summary()

    An *observer* is given each request with its findings (see :mod:`sentineld.html_report`).
    """

    def __init__(
        self,
        burst_window_seconds: int = 60,
        burst_threshold: int = 100,
        enum_distinct_paths: int = 50,
        enum_404_threshold: int = 30,
        max_paths: int = 10_000,
        login_window_seconds: int = 21_600,
        login_failures: int = 20,
        trusted_proxies: Iterable[str] = (),
        rules: Iterable[Union[Rule, Correlation]] = (),
        score_threshold: Optional[int] = None,
        sensitivity: int = DEFAULT_SENSITIVITY,
        observer: Optional[Callable[[LogEvent, List[Finding]], None]] = None,
        ignore: Optional[IgnoreList] = None,
        period: Optional[Period] = None,
        ml: bool = False,
        log_format: Optional[str] = None,
    ):
        if score_threshold is not None:
            check_settings(score_threshold, sensitivity)
        self._score_threshold, self._sensitivity = score_threshold, sensitivity
        self._observer = observer
        self.burst_window = burst_window_seconds
        self.burst_threshold = burst_threshold
        self.enum_distinct_paths = enum_distinct_paths
        self.enum_404_threshold = enum_404_threshold
        self.max_paths = max(max_paths, enum_distinct_paths)     # remembered per address
        given = tuple(rules)
        correlations = [r for r in given if isinstance(r, Correlation)]
        plain = dict.fromkeys(r for r in given if isinstance(r, Rule))
        # A correlation needs its rules, also when it was passed without them.
        plain.update({replace(r, alert=False): None for c in correlations for r in c.rules if r not in plain})
        self._rules = tuple(plain)
        self.correlations = CorrelationWatch(correlations)
        self._ignore = ignore
        self._period = period
        self._proxies = parse_networks(trusted_proxies)
        self._format = LineFormat(log_format) if log_format is not None else None
        self._w3c = self._format or W3CReader()
        self._ml = ml
        self._logins = LoginWatch(login_window_seconds, login_failures)
        self._answers = AnswerWatch(login_window_seconds, login_failures)
        self._late_ignored: Set[Tuple[str, str]] = set()         # already counted as ignored
        self._state: dict[str, _IpState] = defaultdict(
            lambda: _IpState(deque(maxlen=max(1, self.burst_threshold))))
        self._emitted_burst: set[str] = set()
        self.findings: List[Finding] = []
        self.parsed_lines = 0
        self.unparsed_lines = 0   # non-blank lines in no known log format

    # -- ingestion --------------------------------------------------------- #

    def parser(self) -> Callable[[str], Optional[LogEvent]]:
        """A function like :meth:`parse` for a log of its own, whose columns say nothing about other logs."""
        return functools.partial(parse_line, trusted_proxies=self._proxies, w3c=self._format or W3CReader())

    def feed_events(self, events: Iterable[Optional[LogEvent]]) -> None:
        """Requests that were read elsewhere (see :mod:`sentineld.log_files`); None stands for an unknown line."""
        for ev in events:
            if ev is None:
                self.unparsed_lines += 1
            else:
                self.parsed_lines += 1
                self.feed_event(ev)

    def parse(self, line: str) -> Optional[LogEvent]:
        return parse_line(line, self._proxies, self._w3c)

    def feed_lines(self, lines: Iterable[str]) -> List[Finding]:
        new: List[Finding] = []
        for line in lines:
            ev = self.parse(line)
            if ev is not None:
                self.parsed_lines += 1
                new += self.feed_event(ev)
            elif not is_heading(line):
                self.unparsed_lines += 1
        return new

    def feed_event(self, ev: LogEvent) -> List[Finding]:
        if self._period and not self._period.has(ev.time):
            return []
        new: List[Finding] = []
        st = self._state[ev.ip]
        st.total += 1
        if len(st.paths) < self.max_paths:
            st.paths.add(hash(ev.path.split("?", 1)[0]))
        if ev.status == 404:
            st.status_404 += 1

        new += self._kept(ev, self._check_user_agent(ev))
        new += self._check_payloads(ev, st)
        matched = [r for r in self._rules if r.matches(ev)]
        new += self._check_rules(ev, st, matched)
        new += self._kept(ev, self._check_score(ev, new))
        new += self._kept(ev, self._check_correlations(ev, set(matched)))
        new += self._kept(ev, self._check_burst(ev, st))
        new += self._kept(ev, self._check_logins(ev))
        self.findings += new
        if self._observer:
            self._observer(ev, new)
        return new

    def _kept(self, ev: LogEvent, findings: List[Finding]) -> List[Finding]:
        return self._ignore.keep(findings, ev.path) if self._ignore and findings else findings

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
            new += self._kept(ev, [self._find(ev, "recon", "malformed_request", Severity.LOW,
                                              "Request line is not valid HTTP — protocol probe or fuzzer.")])
        for where, value in (("path", ev.path), ("referer", ev.referer), ("user-agent", ev.ua)):
            if not value or value == "-":
                continue
            for f in (scan_target(value, where, self._ignore, self._ml) if where == "path"
                      else self._kept(ev, scan_payload(value, where))):
                # Raw bytes in a malformed line are not evasion of anything.
                if where == "path" and not ev.method and f.category == "evasion":
                    continue
                st.attack_hits += 1
                f.evidence = f.evidence or value[:120]
                f.tags = f.tags + [f"ip:{ev.ip}"]
                new.append(f)
        return new

    def _check_rules(self, ev: LogEvent, st: _IpState, matched: List[Rule]) -> List[Finding]:
        """Detection rules that the user supplied (see :mod:`sentineld.sigma`)."""
        found = self._kept(ev, [self._find(ev, "sigma", r.technique, r.severity, f"Rule: {r.title}")
                                for r in matched if r.alert])
        st.attack_hits += len(found)
        return found

    def _check_correlations(self, ev: LogEvent, matched: Set[Rule]) -> List[Finding]:
        """Rules about several requests (see :mod:`sentineld.correlation`)."""
        new = []
        for rule, counted, group in self.correlations.feed(ev, matched):
            f = self._find(ev, "sigma", rule.technique, rule.severity,
                           f"Rule: {rule.title} ({counted}{'; ' if group else ''}{group})")
            f.evidence = group[:120]
            if "c-ip" not in rule.group_by:     # about many addresses, not about the last one
                f.where, f.tags = "aggregate", []
            new.append(f)
        return new

    def _check_score(self, ev: LogEvent, found: List[Finding]) -> List[Finding]:
        """What the findings of this one request add up to (see :mod:`sentineld.scoring`)."""
        if self._score_threshold is None or not found:
            return []
        score = score_findings(found, self._score_threshold, self._sensitivity)
        if not score.reached:
            return []
        return [self._find(ev, "score", "request_score", Severity.HIGH,
                           f"Request scored {score.points} of {score.threshold}: {', '.join(score.counted)}.")]

    def _check_burst(self, ev: LogEvent, st: _IpState) -> List[Finding]:
        """Report each address once, when its requests in the window reach the threshold."""
        if ev.time is None or ev.ip == "-":     # "-": all clients that the log does not name
            return []
        st.times.append(ev.time)
        now = ev.time.timestamp()
        # abs(): joined logs jump back in time, and what came before that is no part of this window.
        while st.times and abs(now - st.times[0].timestamp()) > self.burst_window:
            st.times.popleft()
        if len(st.times) < self.burst_threshold or ev.ip in self._emitted_burst:
            return []
        self._emitted_burst.add(ev.ip)
        return [self._find(ev, "recon", "request_burst", Severity.HIGH,
                           f"{len(st.times)} requests from {ev.ip} within "
                           f"{self.burst_window}s — burst scanning.")]

    def _check_logins(self, ev: LogEvent) -> List[Finding]:
        if ev.challenge or ev.ip == "-":
            return []
        tries, addresses = self._logins.feed(ev.ip, ev.time, ev.method, ev.path, ev.status)
        hours, new = f"{self._logins.window / 3600:g} h", []
        if tries:
            new.append(self._find(ev, "auth", "password_guessing", Severity.MEDIUM,
                                  f"{tries} refused logins from {ev.ip} within {hours}."))
        if addresses:                           # no address tag: this is not about the last one
            new.append(Finding("auth", "credential_spray", Severity.MEDIUM,
                               f"{addresses} addresses were refused a login within {hours} and hardly any got in — "
                               "guessing spread over many addresses.",
                               where="aggregate", evidence=ev.path[:120]))
        return new + self._check_login_answers(ev, (tries, addresses))

    def _check_login_answers(self, ev: LogEvent, reported: Tuple[int, int]) -> List[Finding]:
        """Guessing that the status does not show, or that is slow (see :mod:`sentineld.login_answers`)."""
        if ev.time is None:
            return []
        new, result = [], outcome(ev.method, ev.path, ev.status)
        for g in self._answers.feed(ev.ip, ev.time.timestamp(), ev.method, ev.path, ev.status, ev.size, ev.ua or "",
                                    result is not None and result[1], reported):
            if g.addresses:
                new.append(Finding("auth", "likely_credential_spray", g.severity, g.text, where="aggregate", evidence=ev.path[:120]))
            else:
                new.append(self._find(ev, "auth", "likely_password_guessing", g.severity, f"{ev.ip}: {g.text}"))
        return new

    def late_logins(self) -> List[Finding]:
        """Password guessing that only what came later in the log gives away."""
        found = [Finding("auth", "likely_password_guessing", g.severity, f"{ip}: {g.text}", where=ip, evidence=page[:120], tags=[f"ip:{ip}"]) if ip
                 else Finding("auth", "likely_credential_spray", g.severity, g.text, where="aggregate", evidence=page[:120])
                 for ip, page, g in self._answers.late()]
        fresh = [f for f in found if (f.technique, f.where) not in self._late_ignored]
        kept = self._ignore.keep(fresh) if self._ignore and fresh else fresh
        self._late_ignored.update((f.technique, f.where) for f in fresh if f not in kept)
        return kept

    # -- reporting --------------------------------------------------------- #

    @property
    def ignored(self) -> Dict[str, int]:
        """Entries of the :class:`~sentineld.IgnoreList` and how many hits each left out."""
        return dict(self._ignore.counts) if self._ignore else {}

    def summary(self) -> List[Finding]:
        """Return the de-duplicated findings plus the cumulative per-IP ones
        (enumeration spread), highest severity first. Safe to call repeatedly."""
        unique: dict[tuple, Finding] = {}
        for f in self.findings:
            unique.setdefault((f.category, f.technique, f.where, f.evidence, tuple(f.tags)), f)
        report = list(unique.values())
        for ip in self._state:
            report += self.aggregates(ip)
        report += self.late_logins()
        report.sort(key=lambda f: f.severity, reverse=True)
        return report

    def aggregates(self, ip: str) -> List[Finding]:
        """What the requests of one address add up to so far."""
        st, out = self._state.get(ip) if ip != "-" else None, []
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
        if not self._ignore or st is None:
            return out
        # This is asked again and again; one address is one ignored hit.
        fresh = [f for f in out if f.technique not in st.ignored]
        kept = self._ignore.keep(fresh)
        st.ignored.update(f.technique for f in fresh if f not in kept)
        return kept

    def forget(self, ip: str) -> None:
        """Drop what is remembered about an address, except its logins: these
        have windows of their own, since slow guessing is mostly silence."""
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
