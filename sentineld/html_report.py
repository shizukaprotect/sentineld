"""
What a log says, as one HTML file for people who do not read logs.

    from sentineld import LogAnalyzer
    from sentineld.html_report import Report

    report = Report()
    analyzer = LogAnalyzer(observer=report.see)
    analyzer.feed_lines(open("access.log"))
    report.add_totals(analyzer.summary())
    html = report.html("en")

The file loads nothing and runs no script, and a Content-Security-Policy inside it says the
same to the browser. What clients wrote appears cut, escaped and with invisible characters made
visible. Only the first rows of each list are shown, so the size does not grow with the log.
"""

from __future__ import annotations

import base64
import hashlib
import html
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from .log_analyzer import LogEvent
from .login_answers import login_page
from .logins import outcome
from .report_text import CLASSES, CSS, LANGUAGES, MONTHS, OTHER, SIGNS, TEXT, UNITS
from .signatures import Finding, Severity

_START = "<!doctype html>\n<html lang="
_NO_ATTACK = ("recon", "auth", "score")         # behaviour and sums, not something sent to a page
_ATTACK_TOOLS = ("sqlmap", "nikto", "nuclei", "ffuf", "gobuster", "masscan", "nmap")
_ROWS, _FIRST_ROWS, _EXAMPLES = 25, 15, 2
_MAX_KEYS = 5000                # pages and requests remembered; clients can invent any number
_MAX_VALUE = 160
_MAX_STEPS = 3000
_BARS = 48
_MONDAY = 4 * 86_400            # 1970 began on a Thursday
_STEPS = (60, 300, 900, 3600, 10_800, 21_600, 43_200, 86_400, 604_800)


class _Request(NamedTuple):
    ip: str
    time: Optional[datetime]
    text: str
    status: int


@dataclass
class _Address:
    attacks: int = 0
    kinds: Counter = field(default_factory=Counter)
    signs: Set[str] = field(default_factory=set)
    answers: Counter = field(default_factory=Counter)       # first digit of the status -> attacks
    examples: Dict[str, _Request] = field(default_factory=dict)
    first: Optional[datetime] = None
    last: Optional[datetime] = None
    refused: Counter = field(default_factory=Counter)       # kind of login page -> refused logins
    accepted: int = 0           # after a refused one
    guessed: bool = False
    likely: str = ""            # the login page, if it looks as if passwords were guessed there

    @property
    def refusals(self) -> int:
        return sum(self.refused.values())


@dataclass
class _Page:
    attacks: int = 0
    kinds: Counter = field(default_factory=Counter)
    answers: Counter = field(default_factory=Counter)


@dataclass
class _First:
    severity: Severity
    kind: str
    request: _Request
    attacks: int = 0


def is_report(start: bytes) -> bool:
    """Whether a file that starts like this is one of these reports, and may be replaced by a new one."""
    return start.startswith(_START.encode()) and b'content="sentineld' in start


def visible(value: str, limit: int = _MAX_VALUE) -> str:
    """Text of a stranger for HTML: cut, escaped, and with every character shown that would hide or
    reorder others, or be drawn over its neighbours."""
    out, before = [], ""
    for c in unicodedata.normalize("NFC", value[:limit]):
        kind = unicodedata.category(c)
        hidden = kind[0] == "C" or kind in ("Zl", "Zp") or kind[0] == "M" and before[:1] == "M"
        out.append(f"\\u{{{ord(c):x}}}" if hidden else html.escape(c))
        before = kind
    return "".join(out) + ("…" if len(value) > limit else "")


class Report:
    """
    Give :meth:`see` to a :class:`~sentineld.LogAnalyzer` as its observer. Findings below *level*
    are only counted, since a weak sign does not make a request an attack.
    """

    def __init__(self, level: Severity = Severity.MEDIUM):
        self.level = level
        self.weak = self.untimed = self.attacks = 0
        self._requests: Counter = Counter()         # address -> requests
        self._addresses: Dict[str, _Address] = {}
        self._kinds: Counter = Counter()
        self._kinds_ok: Counter = Counter()
        self._answers: Counter = Counter()
        self._signs: Counter = Counter()
        self._pages: Dict[str, _Page] = {}
        self._first: Dict[Tuple[str, str, str], _First] = {}
        self._logins_sent: Dict[str, Counter] = {}  # address -> first digit of the status -> logins
        self._likely_spray = ""
        self._rough = self._spray = False
        self._start: Optional[datetime] = None
        self._end: Optional[datetime] = None
        self._zone: timezone = timezone.utc
        self._steps: Dict[int, List[int]] = {}      # number of the time step -> [requests, attacks]
        self._step = _STEPS[0]

    # -- collecting -------------------------------------------------------- #

    def see(self, ev: LogEvent, findings: Sequence[Finding]) -> None:
        self._requests[ev.ip] += 1
        strong = [f for f in findings if f.severity >= self.level]
        attacks = [f for f in strong if f.category not in _NO_ATTACK]
        self.weak += bool(findings) and not strong
        self._see_time(ev.time, bool(attacks))
        self._see_login(ev)
        self._see_likely(strong)
        for f in strong:
            if f.category not in _NO_ATTACK:
                continue
            if f.technique == "credential_spray":
                self._spray = True
            elif f.technique == "password_guessing":
                self._address(ev).guessed = True
            elif f.category == "recon":
                self._address(ev).signs.add(f.technique)
                self._signs[f.technique] += 1
        if attacks:
            self._see_attack(ev, attacks)

    def add_totals(self, findings: Iterable[Finding]) -> None:
        """What only shows at the end of a log, from :meth:`~sentineld.LogAnalyzer.summary`."""
        findings = list(findings)
        self._see_likely([f for f in findings if f.severity >= self.level])
        for f in findings:
            if f.technique in ("path_enumeration", "fuzzing_404s") and f.severity >= self.level and f.evidence in self._requests:
                self._addresses.setdefault(f.evidence, _Address()).signs.add(f.technique)

    def _see_likely(self, findings: Iterable[Finding]) -> None:
        for f in findings:
            if f.technique == "likely_credential_spray":
                self._likely_spray = f.evidence
            elif f.technique == "likely_password_guessing":
                self._addresses.setdefault(f.where, _Address()).likely = f.evidence

    def _address(self, ev: LogEvent) -> _Address:
        address = self._addresses.setdefault(ev.ip, _Address())
        if ev.time is not None:
            address.first = min(address.first or ev.time, ev.time)
            address.last = max(address.last or ev.time, ev.time)
        return address

    def _see_login(self, ev: LogEvent) -> None:
        if ev.method.upper() == "POST" and login_page(ev.path):
            self._logins_sent.setdefault(ev.ip, Counter())[ev.status // 100] += 1
        result = None if ev.challenge else outcome(ev.method, ev.path, ev.status)
        if result is None:
            return
        kind, refused = result
        if refused:
            self._address(ev).refused[kind] += 1
        elif ev.ip in self._addresses and self._addresses[ev.ip].refused[kind]:
            self._addresses[ev.ip].accepted += 1

    def _see_attack(self, ev: LogEvent, attacks: List[Finding]) -> None:
        kinds = list(dict.fromkeys(f.category for f in sorted(attacks, key=lambda f: -f.severity)))
        if len(kinds) > 1 and "evasion" in kinds:   # the disguise of the attack beside it
            kinds.remove("evasion")
        answer, worst = ev.status // 100, max(f.severity for f in attacks)
        self.attacks += 1
        self._answers[answer] += 1
        self._kinds.update(kinds)
        address = self._address(ev)
        request = _Request(ev.ip, ev.time, _shown(ev, attacks), ev.status)
        path = ev.path.partition("?")[0][:_MAX_VALUE + 1]
        page = self._pages.setdefault(path, _Page())
        for seen in (address, page):
            seen.attacks += 1
            seen.kinds.update(kinds)
            seen.answers[answer] += 1
        known = address.examples.get(kinds[0])
        if known is None and len(address.examples) < _EXAMPLES or known and answer == 2 != known.status // 100:
            address.examples[kinds[0]] = request
        if answer == 2:
            self._kinds_ok.update(kinds)
            if worst >= Severity.HIGH or "traversal" in kinds:      # to ask for .env is common, to get it is not
                first = self._first.setdefault((kinds[0], path, ev.ip), _First(worst, kinds[0], request))
                first.attacks += 1
        self._forget()

    def _forget(self) -> None:
        """Keep the half that matters more. A page seen once and dropped may come back and count from 1."""
        if len(self._pages) > _MAX_KEYS:
            best = sorted(self._pages.items(), key=lambda p: -p[1].attacks)[:_MAX_KEYS // 2]
            self._pages, self._rough = dict(best), True
        if len(self._first) > _MAX_KEYS:
            self._first = dict(sorted(self._first.items(), key=lambda p: _rank(p[1]))[:_MAX_KEYS // 2])

    def _see_time(self, time: Optional[datetime], attack: bool) -> None:
        if time is None or not 1990 <= time.year <= 2200:       # a broken clock would stretch the timeline
            self.untimed += 1
            return
        if self._start is None or self._end is None:
            self._start = self._end = time
            self._zone = timezone(time.utcoffset() or timedelta(0))
        self._start, self._end = min(self._start, time), max(self._end, time)
        step = self._steps.setdefault(self._number(time), [0, 0])
        step[0] += 1
        step[1] += attack
        while len(self._steps) > _MAX_STEPS:
            self._widen()

    def _number(self, time: datetime) -> int:
        local = time.timestamp() + (self._zone.utcoffset(None) or timedelta(0)).total_seconds()
        return int((local - _MONDAY) // self._step)

    def _widen(self) -> None:
        """Longer steps, each made of whole old ones."""
        wider = next((s for s in _STEPS if s > self._step), self._step * 2)
        steps: Dict[int, List[int]] = {}
        for number, (requests, attacks) in self._steps.items():
            step = steps.setdefault(number // (wider // self._step), [0, 0])
            step[0] += requests
            step[1] += attacks
        self._steps, self._step = steps, wider

    # -- writing ----------------------------------------------------------- #

    def html(self, language: str = "en", ignored: Optional[Mapping[str, int]] = None, unparsed: int = 0,
             now: Optional[datetime] = None, partial: int = 0) -> str:
        """The report. *ignored* are entries of an :class:`~sentineld.IgnoreList` and their hits,
        *unparsed* the lines that could not be read, *partial* the files that were not read to their end."""
        if language not in LANGUAGES:
            raise ValueError(f"no report in {language!r}, only in {' and '.join(LANGUAGES)}")
        while self._steps and max(self._steps) - min(self._steps) >= _BARS:
            self._widen()
        return _Writer(self, language).whole(ignored or {}, unparsed, partial, now or datetime.now(timezone.utc))

    @property
    def addresses(self) -> int:
        return len(self._requests)


def _shown(ev: LogEvent, attacks: List[Finding]) -> str:
    """The request, or the header that holds the attack."""
    if any(f.where not in ("referer", "user-agent") for f in attacks):
        return f"{ev.method} {ev.path}"[:_MAX_VALUE + 1].strip()
    name = attacks[0].where
    return f"{name}: {ev.referer if name == 'referer' else ev.ua}"[:_MAX_VALUE + 1]


def _rank(first: _First) -> Tuple[int, int]:
    return -first.severity, -first.attacks


def _by_attacks(items: Dict[str, Any]) -> List[Tuple[str, Any]]:
    return sorted(items.items(), key=lambda p: (-p[1].attacks, p[0]))


class _Writer:
    """One report in one language."""

    def __init__(self, report: Report, language: str):
        self.r, self.language, self.t = report, language, TEXT[language]
        self._sections = 0

    def whole(self, ignored: Mapping[str, int], unparsed: int, partial: int, now: datetime) -> str:
        from . import __version__
        style = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
        sections = [self._first(), self._timeline(), self._kinds(), self._addresses(), self._pages(), self._logins(), self._signs(),
                    self._ignored(ignored), self._limits(unparsed, partial)]
        return f"""{_START}"{self.language}">
<meta charset="utf-8">
<meta name="generator" content="sentineld {__version__}">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-{style}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{self.t["title"]} – sentineld</title>
<style>{CSS}</style>
<body>
<a class="skip" href="#results">{self.t["skip"]}</a>
<div class="page">
<header>
<p class="brand">SENTIN<span>ELD</span></p>
<h1>{self.t["title"]}</h1>
<p class="meta">{self._period()}<br>{self.t["made"].format(self._time(now.astimezone(self.r._zone)))}</p>
</header>
<main id="results">
{self._verdict()}
{"".join(sections)}</main>
<footer>{self.t["footer"].format(__version__)}</footer>
</div>
</body>
</html>
"""

    # -- pieces ------------------------------------------------------------ #

    def _count(self, number: int) -> str:
        text = f"{number:,}"
        return text.replace(",", ".") if self.language == "tr" else text

    def _time(self, time: datetime, day_only: bool = False) -> str:
        day = f"{time.day} {MONTHS[self.language][time.month - 1]} {time.year}"
        return day if day_only else f"{day} {time:%H:%M}"

    def _local(self, time: Optional[datetime]) -> str:
        return self._time(time.astimezone(self.r._zone)) if time else "–"

    def _seen(self, first: Optional[datetime], last: Optional[datetime]) -> str:
        start, end = self._local(first), self._local(last)
        return f'<span class="when">{start}</span>' + (f' – <span class="when">{end}</span>' if start != end else "")

    def _period(self) -> str:
        if self.r._start is None:
            return self.t["no_period"]
        return f"{self.t['period'].format(self._local(self.r._start), self._local(self.r._end))} ({self.t['zone'].format(self.r._zone)})"

    def _head(self, key: str) -> str:
        self._sections += 1
        return f'<h2><i aria-hidden="true">{self._sections:02d}</i> {self.t[key]}</h2>\n'

    def _name(self, kind: str) -> str:
        return CLASSES.get(kind, OTHER)[self.language][0]

    def _names(self, kinds: Counter) -> str:
        return ", ".join(self._name(kind) for kind, _ in kinds.most_common(5))

    def _sign(self, technique: str) -> str:
        name = technique.rpartition(":")[2]
        kind = technique if name == technique else "tool" if name in _ATTACK_TOOLS else "client"
        texts = SIGNS.get(kind)
        return texts[self.language].format(name.rstrip("/")) if texts else html.escape(technique)

    def _answers(self, answers: Counter) -> str:
        groups = Counter({"s2": answers[2], "s3": answers[3], "s4": answers[4], "s5": answers[5]})
        groups["s0"] = sum(answers.values()) - sum(groups.values())
        return ", ".join(self.t[key].format(self._count(n)) for key, n in groups.items() if n)

    @staticmethod
    def _code(text: str) -> str:
        return f'<code dir="ltr">{visible(text)}</code>'        # "dir" also keeps its direction from leaking out

    def _ip(self, text: str) -> str:
        code = self._code(text)                 # a log may also hold host names, which can be long
        return code.replace("<code", '<code class="when"', 1) if len(text) <= 39 else code

    @staticmethod
    def _table(heads: Sequence[str], rows: Iterable[Sequence[str]], wide: bool = True) -> str:
        """The first cell of a row names it. The roles are for phones, where the rows become blocks
        and browsers would forget that this is a table."""
        head = "".join(f'<th role="columnheader" scope="col">{h}</th>' for h in heads)
        body = "".join(
            f'<tr role="row"><th role="rowheader" scope="row">{row[0]}</th>'
            + "".join(f'<td role="cell" class="num" data-name="{name}">{cell}</td>' for name, cell in zip(heads[1:], row[1:]))
            + "</tr>\n" for row in rows)
        return (f'<table role="table"{" class=wide" if wide else ""}><thead role="rowgroup"><tr role="row">{head}</tr></thead>\n'
                f'<tbody role="rowgroup">\n{body}</tbody></table>\n')

    # -- sections ---------------------------------------------------------- #

    def _verdict(self) -> str:
        r, t = self.r, self.t
        succeeded = r._answers[2]
        if r.attacks:
            state, key, more = ("bad", "attacks", t["success"]) if succeeded else ("", "attacks", t["no_success"])
        elif r._addresses and (r._signs or r._spray or r._likely_spray or any(a.guessed or a.likely or a.signs for a in r._addresses.values())):
            state, key, more = "", "signs", ""
        else:
            state, key, more = ("good", "clean", "") if r._requests else ("", "empty", "")
        tiles = [("requests", sum(r._requests.values())), ("addresses", r.addresses), ("attack_requests", r.attacks),
                 ("attackers", sum(a.attacks > 0 for a in r._addresses.values())), ("answered_ok", succeeded)]
        items = "".join(f"<li><b>{self._count(n)}</b>{t[name]}</li>\n" for name, n in tiles)
        return (f'<section class="verdict {state}"><h2>{t[key + "_head"]}</h2>\n<p>{t[key]}</p>\n{f"<p>{more}</p>" if more else ""}</section>\n'
                f'<ul class="tiles">\n{items}</ul>\n')

    def _first(self) -> str:
        found = sorted(self.r._first.values(), key=_rank)[:_FIRST_ROWS]
        if not found:
            return ""
        rows = [(self._name(f.kind), self._code(f.request.text), self._ip(f.request.ip), self._count(f.attacks),
                 self._seen(f.request.time, f.request.time))
                for f in found]
        t = self.t
        return (f'<section>{self._head("first_head")}<p>{t["first"]}</p>\n'
                + self._table([t["kind"], t["example"], t["address"], t["attempts"], t["seen"]], rows) + "</section>\n")

    def _timeline(self) -> str:
        steps, t = self.r._steps, self.t
        if not steps:
            return ""
        numbers = range(min(steps), max(steps) + 1)
        days = self.r._step >= 86_400
        labels = [self._time(datetime(1970, 1, 5) + timedelta(seconds=n * self.r._step), days) for n in range(numbers[0], numbers[-1] + 2)]
        values = [steps.get(n, (0, 0)) for n in numbers]
        unit = next(u for u in (86_400, 3600, 60) if self.r._step >= u)
        ends = f'<div class="axis"><span>{labels[0]}</span><span>{labels.pop()}</span></div>'
        charts = "".join(self._chart(name, look, labels, [v[i] for v in values]) + ends + "</figure>\n"
                         for i, (name, look) in enumerate((("time_all", "all"), ("time_bad", "hits"))))
        rows = [(label, self._count(v[0]), self._count(v[1])) for label, v in zip(labels, values) if v[0]]
        length = UNITS[self.language][unit].format(self.r._step // unit)
        return (f'<section>{self._head("time_head")}<p>{t["time_step"].format(length)}</p>\n{charts}'
                f'<details><summary>{t["time_table"]}</summary>\n'
                + self._table([t["from"], t["time_all"], t["time_bad"]], rows, wide=False) + "</details></section>\n")

    def _chart(self, name: str, look: str, labels: List[str], values: List[int]) -> str:
        """Bars stretch with the page; everything that must not stretch is HTML around them."""
        most = max(values)
        width = 1000 / max(len(values), 12)
        bars = []
        for i, (label, n) in enumerate(zip(labels, values)):
            height = max(100 * n / most, 2) if n else 0         # one attack among a million is still to be seen
            bars.append(f'<g><title>{label}: {self._count(n)}</title><rect class="area" x="{i * width:.1f}" y="0" width="{width:.1f}" height="100"/>'
                        f'<rect x="{i * width + width / 10:.1f}" y="{100 - height:.1f}" width="{width * .8:.1f}" height="{height:.1f}"/></g>')
        title, peak = self.t[name], self.t["most"].format(self._count(most))
        return (f'<figure class="chart {look}"><figcaption><b>{title}</b><span>{peak}</span></figcaption>\n'
                f'<svg viewBox="0 0 1000 100" preserveAspectRatio="none" role="img" aria-label="{title}, {peak}">{"".join(bars)}</svg>\n')

    def _kinds(self) -> str:
        cards, t = [], self.t
        for kind, n in self.r._kinds.most_common(_ROWS):
            name, what, advice = CLASSES.get(kind, OTHER)[self.language]
            ok = self.r._kinds_ok[kind]
            answered = f', <span class="warn">{t["ok_of"]}: {self._count(ok)}</span>' if ok else ""
            cards.append(f'<article><h3>{name}</h3>\n<p class="count">{t["attempts"]}: {self._count(n)}{answered}</p>\n'
                         f'<p>{what}</p>\n<p><b>{t["do"]}</b> {advice}</p></article>\n')
        return f'<section>{self._head("kinds_head")}<div class="cards">\n{"".join(cards)}</div></section>\n' if cards else ""

    def _addresses(self) -> str:
        found = [(ip, a) for ip, a in _by_attacks(self.r._addresses) if a.attacks]
        if not found:
            return ""
        t, rows = self.t, []
        for ip, a in found[:_ROWS]:
            tried = self._names(a.kinds) + "".join(f"<p>{self._code(e.text)}</p>" for e in a.examples.values())
            rows.append((self._ip(ip), t["of_requests"].format(self._count(a.attacks), self._count(self.r._requests[ip])), tried,
                         self._answers(a.answers), self._seen(a.first, a.last)))
        return (f'<section>{self._head("ips_head")}<p>{t["ips"].format(self._count(len(rows)), self._count(len(found)))}</p>\n'
                + self._table([t["address"], t["attempts"], t["tried"], t["answers"], t["seen"]], rows) + "</section>\n")

    def _pages(self) -> str:
        found, t = _by_attacks(self.r._pages), self.t
        if not found:
            return ""
        rows = [(self._code(path or "/"), self._count(p.attacks), self._names(p.kinds), self._answers(p.answers)) for path, p in found[:_ROWS]]
        rough = f'\n<p>{t["pages_rough"]}</p>' if self.r._rough else ""
        return (f'<section>{self._head("pages_head")}<p>{t["pages"].format(self._count(len(rows)), self._count(len(found)))}</p>{rough}\n'
                + self._table([t["page"], t["attempts"], t["kinds"], t["answers"]], rows) + "</section>\n")

    def _logins(self) -> str:
        t = self.t
        guessed = sorted(((ip, a) for ip, a in self.r._addresses.items() if a.guessed), key=lambda p: (-p[1].accepted, -p[1].refusals))
        likely = self._likely_logins()
        if not (guessed or likely or self.r._spray):
            return ""
        out = f'<section>{self._head("login_head")}'
        if guessed:
            rows = [(self._ip(ip), self._count(a.refusals),
                     f'<span class="warn">{t["yes"].format(self._count(a.accepted))}</span>' if a.accepted else t["no"],
                     self._seen(a.first, a.last)) for ip, a in guessed[:_ROWS]]
            out += f'<p>{t["login"]}</p>\n' + self._table([t["address"], t["refused"], t["accepted"], t["seen"]], rows)
        if self.r._spray:
            out += f'<p>{t["spray"].format(self._count(sum(a.refusals > 0 for a in self.r._addresses.values())))}</p>\n'
        return f'{out}{likely}<p><b>{t["do"]}</b> {t["login_do"]}</p></section>\n'

    def _likely_logins(self) -> str:
        """Guessing that was concluded, not read from the status."""
        t, out = self.t, ""
        found = [(ip, a.likely, self.r._logins_sent.get(ip, Counter())) for ip, a in self.r._addresses.items() if a.likely and not a.guessed]
        if found:
            found.sort(key=lambda p: -sum(p[2].values()))
            out = f'<p>{t["likely"]}</p>\n' + self._table(
                [t["address"], t["page"], t["login_tries"], t["answers"]],
                [(self._ip(ip), self._code(page), self._count(sum(n.values())), self._answers(n)) for ip, page, n in found[:_ROWS]])
        if self.r._likely_spray:
            out += f'<p>{t["likely_spray"].format(self._code(self.r._likely_spray))}</p>\n'
        return out

    def _signs(self) -> str:
        addresses = Counter(sign for a in self.r._addresses.values() for sign in a.signs)
        if not addresses:
            return ""
        rows = []
        for sign, n in addresses.most_common(_ROWS):
            some = [ip for ip, a in _by_attacks(self.r._addresses) if sign in a.signs][:3]
            rows.append((self._sign(sign), self._count(n), ", ".join(map(self._ip, some)) + (" …" if n > len(some) else "")))
        t = self.t
        return (f'<section>{self._head("signs_table")}<p>{t["signs_note"]}</p>\n'
                + self._table([t["sign"], t["how_many"], t["such_as"]], rows) + "</section>\n")

    def _ignored(self, ignored: Mapping[str, int]) -> str:
        if not ignored:
            return ""
        rows = [(self._code(entry), self._count(n)) for entry, n in Counter(ignored).most_common(_ROWS)]
        return (f'<section>{self._head("ignored_head")}<p>{self.t["ignored"]}</p>\n'
                + self._table([self.t["entry"], self.t["hits"]], rows) + "</section>\n")

    def _limits(self, unparsed: int, partial: int) -> str:
        t = self.t
        counts = (("partial", partial), ("unparsed", unparsed), ("untimed", self.r.untimed), ("weak", self.r.weak))
        items = [t[key].format(self._count(n)) for key, n in counts if n]
        items += [t["limit_log"], t["limit_status"], t["limit_miss"], t["limit_login"], t["private"]]
        return f'<section>{self._head("limits_head")}<ul class="limits">\n' + "".join(f"<li>{i}</li>\n" for i in items) + "</ul></section>\n"
