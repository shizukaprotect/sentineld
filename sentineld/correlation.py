"""
Sigma correlation rules: several matching requests that only mean something together.

    title: One address, many accounts pages
    correlation:
        type: value_count
        rules: account_page             # the name or id of other rules
        group-by: c-ip
        timespan: 10m
        condition: {field: cs-uri-stem, gte: 50}
    level: medium

Supported are ``event_count`` (requests that match), ``value_count`` (different values of
a field in them) and ``temporal`` (every rule matched, in any order), each within
``timespan`` and separately for every combination of the ``group-by`` fields. A rule that
a correlation refers to no longer reports on its own, unless ``generate: true`` is set.

A log is read once, from its start and without an end, so only "at least" and "more than"
can be decided. Other conditions, ``aliases``, ``temporal_ordered`` and correlations of
correlations are refused.

Memory is bounded: past ``max_groups`` groups, or ``max_stored`` remembered requests and
values, the group that was quiet the longest is dropped, and counted if it was still in use.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .sigma import _FIELDS, Rule, SigmaError, rule_heading
from .signatures import Severity

if TYPE_CHECKING:
    from .log_analyzer import LogEvent

_KINDS = ("event_count", "value_count", "temporal")
_KEYS = {"type", "rules", "group-by", "timespan", "condition", "generate"}
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_MAX_COUNT = 100_000            # what one group may have to remember


@dataclass(frozen=True)
class Correlation:
    title: str
    technique: str
    severity: Severity
    source: str
    kind: str
    rules: Tuple[Rule, ...]
    group_by: Tuple[str, ...]
    seconds: int
    count: int                  # this many requests, values or rules
    field: str = ""             # value_count: the field whose values are counted
    generate: bool = False      # the rules referred to also report on their own


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #

def _names(value: Any, what: str) -> List[str]:
    items = value if isinstance(value, list) else [value]
    if not items or not all(isinstance(i, (str, int)) and str(i) for i in items):
        raise SigmaError(f"{what} is missing or not a list of names")
    return list(dict.fromkeys(map(str, items)))


def _known_field(name: Any) -> str:
    if not isinstance(name, str) or name.lower() not in _FIELDS:
        raise SigmaError(f"an access log has no field {name}")
    return name.lower()


def _seconds(value: Any) -> int:
    m = re.fullmatch(r"([0-9]{1,6})([smhd])", str(value))
    if not m or not int(m[1]):
        raise SigmaError(f"timespan {value!r} is not a number followed by s, m, h or d")
    return int(m[1]) * _UNITS[m[2]]


def _count(condition: Any) -> int:
    """The number of a "gte: 10" or "gt: 9" condition."""
    if not isinstance(condition, dict) or len(condition) != 1 or not set(condition) <= {"gt", "gte"}:
        raise SigmaError("a correlation condition must be one of gt or gte; others need the whole log")
    (operator, number), = condition.items()
    if type(number) is not int:
        raise SigmaError(f"{number!r} is not a whole number")
    number += operator == "gt"
    if not 1 <= number <= _MAX_COUNT:
        raise SigmaError(f"a correlation can count from 1 to {_MAX_COUNT}")
    return number


def _needed(kind: str, condition: Any, referred: int) -> Tuple[int, str]:
    """(how many, the field whose values are counted)"""
    if kind == "temporal":
        count = referred if condition is None else _count(condition)
        if count > referred:
            raise SigmaError(f"the condition asks for {count} rules, but only {referred} are named")
        return count, ""
    if kind == "event_count":
        return _count(condition), ""
    if not isinstance(condition, dict) or "field" not in condition:
        raise SigmaError("value_count needs a field in its condition")
    return _count({k: v for k, v in condition.items() if k != "field"}), _known_field(condition["field"])


def _checked_body(document: Dict[str, Any]) -> Dict[str, Any]:
    body = document.get("correlation")
    if not isinstance(body, dict):
        raise SigmaError("correlation is not a map")
    unknown = {str(k) for k in body} - _KEYS
    if unknown:
        raise SigmaError(f"{', '.join(sorted(unknown))} is not supported in a correlation")
    if "detection" in document:
        raise SigmaError("a rule has either a detection or a correlation")
    if body.get("type") not in _KINDS:
        raise SigmaError(f"correlation type {body.get('type')} is not supported")
    return body


def compile_correlation(document: Dict[str, Any], rules: Sequence[Rule], source: str = "") -> Correlation:
    """*rules* are those it may refer to. Raises :class:`SigmaError` for what is not supported."""
    body = _checked_body(document)
    kind = body["type"]
    referred = tuple(dict.fromkeys(_find(name, rules) for name in _names(body.get("rules"), "rules")))
    count, field = _needed(kind, body.get("condition"), len(referred))
    generate = body.get("generate", document.get("generate", False))
    if not isinstance(generate, bool):
        raise SigmaError("generate is neither true nor false")
    grouping = body.get("group-by")
    fields = () if grouping is None else tuple(_known_field(n) for n in _names(grouping, "group-by"))
    title, slug, severity = rule_heading(document, source)
    return Correlation(title, slug, severity, source, kind, referred, fields, _seconds(body.get("timespan")),
                       count, field, generate)


def _find(name: str, rules: Sequence[Rule]) -> Rule:
    found = [r for r in rules if name in (r.name, r.id)]
    if not found:
        raise SigmaError(f"it refers to {name!r}, which is not among the usable rules")
    if len(found) > 1:
        raise SigmaError(f"it refers to {name!r}, which is the name of {len(found)} rules")
    return found[0]


# --------------------------------------------------------------------------- #
# Counting
# --------------------------------------------------------------------------- #

class _Group:
    __slots__ = ("seen", "reported", "marks")

    def __init__(self) -> None:
        self.seen = 0.0
        self.reported = False
        # What was counted -> when, oldest first: a running number for each request, the
        # hash of each value, or the position of each rule.
        self.marks: "OrderedDict[int, float]" = OrderedDict()


class _Counter:
    def __init__(self, correlation: Correlation, max_groups: int, max_stored: int):
        self.correlation = correlation
        self._rules = {rule: i for i, rule in enumerate(correlation.rules)}
        self._max_groups, self._max_stored = max(1, max_groups), max(correlation.count, max_stored)
        self._groups: "OrderedDict[int, _Group]" = OrderedDict()
        self._stored = self._serial = 0
        self.dropped = 0

    def _marks(self, ev: "LogEvent", matched: Iterable[Rule]) -> List[int]:
        mine = [self._rules[r] for r in matched if r in self._rules]
        if not mine or self.correlation.kind == "temporal":
            return mine
        if self.correlation.kind == "value_count":
            value = _FIELDS[self.correlation.field](ev)
            return [] if value in (None, "", "-") else [hash(value)]
        self._serial += 1               # a request counts once, whichever of the rules it matches
        return [self._serial]

    def feed(self, ev: "LogEvent", matched: Iterable[Rule], now: float) -> int:
        """How many were counted, if this request made it enough; else 0."""
        marks = self._marks(ev, matched)
        if not marks:
            return 0
        c = self.correlation
        # Only the hash is kept: a client may send megabytes as its name.
        group = self._group(hash(tuple(_FIELDS[name](ev) or "" for name in c.group_by)), now)
        before = len(group.marks)
        for mark in marks:
            group.marks[mark] = now
            group.marks.move_to_end(mark)
        # Lines can be slightly out of order, and joined logs can jump back by days.
        while group.marks and abs(now - next(iter(group.marks.values()))) > c.seconds:
            group.marks.popitem(last=False)
        limit = len(c.rules) if c.kind == "temporal" else c.count
        while len(group.marks) > limit:
            group.marks.popitem(last=False)
        self._stored += len(group.marks) - before
        self._shrink(now)
        enough = len(group.marks) >= c.count
        new, group.reported = enough and not group.reported, enough
        return len(group.marks) if new else 0

    def _group(self, key: int, now: float) -> _Group:
        group = self._groups.get(key)
        if group is None:
            group = self._groups[key] = _Group()
        group.seen = now
        self._groups.move_to_end(key)
        return group

    def _shrink(self, now: float) -> None:
        while len(self._groups) > 1:
            group = next(iter(self._groups.values()))
            expired = abs(now - group.seen) > self.correlation.seconds
            if not expired and len(self._groups) <= self._max_groups and self._stored <= self._max_stored:
                return
            self._groups.popitem(last=False)
            self._stored -= len(group.marks)
            self.dropped += not expired


class CorrelationWatch:
    """Feed it every request together with the rules that matched it."""

    def __init__(self, correlations: Iterable[Correlation], max_groups: int = 20_000, max_stored: int = 500_000):
        self._counters = [_Counter(c, max_groups, max_stored) for c in correlations]
        self.untimed = 0        # requests that matched a rule but have no time

    @property
    def dropped(self) -> int:
        """Groups given up while they could still have reached their count."""
        return sum(c.dropped for c in self._counters)

    def feed(self, ev: "LogEvent", matched: Set[Rule]) -> List[Tuple[Correlation, str, str]]:
        """(correlation, what was counted, group) for each one that this request completes."""
        if not self._counters or not matched:
            return []
        if ev.time is None:
            self.untimed += any(r in matched for c in self._counters for r in c.correlation.rules)
            return []
        out, now = [], ev.time.timestamp()
        for counter in self._counters:
            c = counter.correlation
            number = counter.feed(ev, matched, now)
            if number:
                what = {"event_count": "matching requests", "value_count": f"different values of {c.field}",
                        "temporal": "rules matched"}[c.kind]
                group = ", ".join(f"{name}={_short(_FIELDS[name](ev))}" for name in c.group_by)
                out.append((c, f"{number} {what} within {_duration(c.seconds)}", group))
        return out


def _short(value: Optional[str]) -> str:
    return (value or "-")[:80]


def _duration(seconds: int) -> str:
    unit = next(u for u in ("d", "h", "m", "s") if seconds % _UNITS[u] == 0)
    return f"{seconds // _UNITS[unit]} {unit}"
