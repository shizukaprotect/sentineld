"""
A list of addresses to block, worked out from an access log.

Nothing here changes a firewall or a web server: the list is text, and whether to use it
is up to its reader. An address is listed when enough of its requests were attacks and
those are not a small part of what it sends, since many people can share one address.
Private addresses, your proxies and the ones you allow are never listed.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterable, List, NamedTuple, Optional, Sequence, Union

from .log_analyzer import LogAnalyzer, LogEvent
from .log_formats import is_heading, parse_networks
from .signatures import Finding, Severity

Address = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
FORMATS = ("list", "nftables", "nginx", "apache")
_HOUR = 3600
# An address with this share of a log's requests is more likely a proxy than an attacker.
_PROXY_SHARE, _PROXY_MINIMUM = 0.5, 100


class Entry(NamedTuple):
    address: Address
    attacks: int
    requests: int
    kinds: List[str]        # what was tried, most frequent first
    hours: int              # suggested duration


class Held(NamedTuple):
    address: Address
    reason: str


@dataclass
class _Seen:
    """Requests and attacks of one address per hour, so that old ones can be left out."""
    requests: Counter = field(default_factory=Counter)
    attacks: Counter = field(default_factory=Counter)
    kinds: Counter = field(default_factory=Counter)
    public: bool = True
    guessing: Optional[int] = None      # the hour in which it was caught guessing passwords
    likely: Optional[int] = None        # or in which its logins looked like that
    unsure: Optional[int] = None        # or in which they may as well have been a harmless program's


def _parse(text: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def network_of(text: str) -> Optional[Address]:
    """The address as a network: one IPv4 address, or an IPv6 /64, which belongs to one customer.
    None if *text* is no address."""
    address = _parse(text)
    if address is None:
        return None
    return ipaddress.ip_network((address, 32 if address.version == 4 else 64), strict=False)


class Blocklist:
    """
    Feed it the lines of a log, then ask for :meth:`entries` and :meth:`held`.

    *strikes* attacks within the last *within* hours of the log list an address, if they are at least
    *share* of its requests. The first block is suggested for an hour, and each further attack doubles
    that, up to *longest* hours. Too many refused logins list an address by themselves, also if it only
    looks as if they were refused.
    """

    def __init__(self, strikes: int = 3, share: float = 0.1, within: int = 24, longest: int = 168,
                 allow: Iterable[str] = (), trusted_proxies: Sequence[str] = (),
                 log_format: Optional[str] = None):
        if strikes < 1 or within < 1 or longest < 1 or not 0 <= share <= 1:
            raise ValueError("strikes, within and longest must be at least 1, and share between 0 and 1")
        self.strikes, self.share, self.within, self.longest = strikes, share, within, longest
        self._allow = parse_networks([*allow, *trusted_proxies])
        self.analyzer = LogAnalyzer(trusted_proxies=trusted_proxies, log_format=log_format)
        self._seen: Dict[Address, _Seen] = {}
        self.newest: Optional[datetime] = None
        self.unreadable = 0         # requests whose client is no address, e.g. a host name

    def feed(self, lines: Iterable[str]) -> None:
        for line in lines:
            event = self.analyzer.parse(line)
            if event is not None or not is_heading(line):
                self.feed_events([event])

    def feed_events(self, events: Iterable[Optional[LogEvent]]) -> None:
        """Requests that were read elsewhere (see :mod:`sentineld.log_files`); None stands for an unknown line."""
        for event in events:
            before = len(self.analyzer.findings)
            if event is None:
                self.analyzer.unparsed_lines += 1
                continue
            self.analyzer.parsed_lines += 1
            self._count(event, self.analyzer.feed_event(event))
            del self.analyzer.findings[before:]     # only the numbers are kept

    def _count(self, event: LogEvent, findings: List[Finding]) -> None:
        address, network = _parse(event.ip), network_of(event.ip)
        if address is None or network is None:
            self.unreadable += 1
            return
        if event.time is not None and (self.newest is None or event.time > self.newest):
            self.newest = event.time
        hour = int(event.time.timestamp() // _HOUR) if event.time is not None else -1
        seen = self._seen.setdefault(network, _Seen())
        seen.requests[hour] += 1
        seen.public &= address.is_global      # one address says more than its /64: ::1 is this machine
        attacks = {f.category for f in findings if f.severity >= Severity.MEDIUM and f.category not in ("recon", "auth", "score")}
        if attacks:
            seen.attacks[hour] += 1
            seen.kinds.update(attacks)
        if any(f.technique == "password_guessing" for f in findings):
            seen.guessing = hour
        self._see_likely(seen, findings, hour)

    @staticmethod
    def _see_likely(seen: _Seen, findings: List[Finding], hour: int) -> None:
        for f in findings:
            if f.technique == "likely_password_guessing":
                if f.severity >= Severity.MEDIUM:
                    seen.likely = hour
                else:
                    seen.unsure = hour

    def _see_late(self) -> None:
        for f in self.analyzer.late_logins():
            network = network_of(f.where)
            seen = self._seen.get(network) if network else None
            if seen:
                self._see_likely(seen, [f], max(seen.requests))

    def _is_recent(self, hour: Optional[int]) -> bool:
        return hour is not None and self._recent(Counter([hour])) > 0

    def _recent(self, hours: Counter) -> int:
        """Requests without a time cannot be called old, so they count."""
        since = self.newest.timestamp() // _HOUR - self.within if self.newest else 0
        return sum(n for hour, n in hours.items() if hour < 0 or hour > since)

    def _judge(self) -> Iterable[Union[Entry, Held]]:
        self._see_late()
        everything = sum(self._recent(s.requests) for s in self._seen.values())
        for network, seen in self._seen.items():
            attacks, requests = self._recent(seen.attacks), self._recent(seen.requests)
            guessed, likely = self._is_recent(seen.guessing), self._is_recent(seen.likely)
            guessing = guessed or likely
            if attacks < self.strikes and not guessing:
                if self._is_recent(seen.unsure):
                    yield Held(network, "logs in again and again like password guessing, or like a program such as a monitoring check")
                continue
            reason = self._spared(network, seen.public, attacks, requests, everything, guessing)
            if reason:
                yield Held(network, reason)
                continue
            kinds = [kind for kind, _ in seen.kinds.most_common()] + (["password guessing"] if guessed else ["likely password guessing"] * likely)
            doubled = min(max(attacks - self.strikes, 0), 20)
            yield Entry(network, attacks, requests, kinds, min(2 ** doubled, self.longest))

    def _spared(self, network: Address, public: bool, attacks: int, requests: int, everything: int, guessing: bool) -> str:
        if not public:
            return "not a public address; if it is your proxy, name it with --trusted-proxy"
        if any(network.version == other.version and network.overlaps(other) for other in self._allow):
            return "allowed by you"
        if everything >= _PROXY_MINIMUM and requests > everything * _PROXY_SHARE:
            return f"sent {requests} of all {everything} requests; if it is your proxy or CDN, name it with --trusted-proxy"
        if not guessing and attacks < requests * self.share:
            return f"only {attacks} of its {requests} requests were attacks, so others may share this address"
        return ""

    def entries(self) -> List[Entry]:
        """What to block, the most attacks first."""
        return sorted((e for e in self._judge() if isinstance(e, Entry)), key=lambda e: (-e.attacks, str(e.address)))

    def held(self) -> List[Held]:
        """Addresses that attacked and are still not listed, with the reason."""
        return sorted((e for e in self._judge() if isinstance(e, Held)), key=lambda e: str(e.address))


def _short(network: Address) -> str:
    return str(network.network_address) if network.version == 4 else str(network)


def _why(entry: Entry) -> str:
    # Only numbers and names from this package: nothing a client wrote may end up in a config file.
    return f"{entry.attacks} of {entry.requests} requests: {', '.join(entry.kinds[:4])}"


def _nftables(entries: List[Entry], ports: Sequence[int]) -> List[str]:
    lines = ["# Check:  nft -c -f FILE     Use:  nft -f FILE     Undo:  nft delete table inet sentineld",
             "table inet sentineld", "delete table inet sentineld", "table inet sentineld {"]
    for version, name, kind in ((4, "bad4", "ipv4_addr"), (6, "bad6", "ipv6_addr")):
        some = [e for e in entries if e.address.version == version]
        lines += [f"  set {name} {{", f"    type {kind}", "    flags interval, timeout"]
        if some:
            lines += ["    elements = {", *(f'      {_short(e.address)} timeout {e.hours}h comment "{_why(e)}",' for e in some), "    }"]
        lines.append("  }")
    web = ", ".join(str(p) for p in ports)
    return lines + ["  chain web {", "    type filter hook prerouting priority mangle; policy accept;",
                    f"    meta l4proto {{ tcp, udp }} th dport {{ {web} }} ip saddr @bad4 drop",
                    f"    meta l4proto {{ tcp, udp }} th dport {{ {web} }} ip6 saddr @bad6 drop", "  }", "}"]


def render(entries: List[Entry], form: str = "list", ports: Sequence[int] = (80, 443)) -> str:
    """The list as text in one of :data:`FORMATS`."""
    if form == "nftables":
        lines = _nftables(entries, ports)
    elif form == "nginx":
        lines = [f"deny {_short(e.address)};  # {_why(e)}" for e in entries]
    elif form == "apache":
        lines = ["<RequireAll>", "  Require all granted"]
        for e in entries:
            lines += [f"  # {_why(e)}", f"  Require not ip {_short(e.address)}"]
        lines.append("</RequireAll>")
    elif form == "list":
        lines = [f"{_short(e.address)}  # {_why(e)}" for e in entries]
    else:
        raise ValueError(f"unknown format {form!r}")
    return "\n".join(["# Made by sentineld from an access log. Read it before you use it.", *lines]) + "\n"
