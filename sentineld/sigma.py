"""
Apply Sigma detection rules to access logs.

    sentineld logs access.log --sigma rules/web

Sigma is a shared format for log detection rules. The rules are yours to choose and
are read from disk; none come with sentineld. Only rules for web servers are used
(``logsource: category: webserver``), and a rule that needs something an access log
does not hold, or a feature not supported here, is skipped and reported: a rule
that quietly never matches would look like a clean log. Rules that count others over
time are in :mod:`sentineld.correlation`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

from .signatures import Severity
from .yaml_lite import load_all

if TYPE_CHECKING:
    from .correlation import Correlation
    from .log_analyzer import LogEvent

Test = Callable[["LogEvent"], bool]

_LEVELS = {"informational": Severity.INFO, "low": Severity.LOW, "medium": Severity.MEDIUM,
           "high": Severity.HIGH, "critical": Severity.CRITICAL}
_MAX_RULE_BYTES = 1_000_000


def _stem(ev: "LogEvent") -> str:
    return ev.path.partition("?")[0]


def _extension(ev: "LogEvent") -> str:
    name = _stem(ev).rpartition("/")[2]
    return name.rpartition(".")[2] if "." in name else ""


def _query(ev: "LogEvent") -> str:
    return ev.path.partition("?")[2]


# Rules for proxies and servers name the same thing differently.
_FIELDS: Dict[str, Callable[["LogEvent"], Optional[str]]] = {
    "cs-method": lambda ev: ev.method,
    "c-uri": lambda ev: ev.path,
    "cs-uri": lambda ev: ev.path,
    "cs-uri-stem": _stem,
    "c-uri-stem": _stem,
    "cs-uri-query": _query,
    "c-uri-query": _query,
    "c-uri-extension": _extension,
    "sc-status": lambda ev: str(ev.status),
    "sc-bytes": lambda ev: str(ev.size),
    "c-useragent": lambda ev: ev.ua,
    "cs-user-agent": lambda ev: ev.ua,
    "cs-referer": lambda ev: ev.referer,
    "cs-referrer": lambda ev: ev.referer,
    "c-ip": lambda ev: ev.ip,
}


class SigmaError(ValueError):
    """The rule cannot be applied to an access log."""


@dataclass(frozen=True)
class Rule:
    title: str
    technique: str
    severity: Severity
    source: str
    matches: Test
    name: str = ""
    id: str = ""
    alert: bool = field(default=True, compare=False)    # False: only counted by a correlation


# --------------------------------------------------------------------------- #
# Values
# --------------------------------------------------------------------------- #

def _wildcards(value: str) -> str:
    """Sigma's * and ? as a regular expression; a backslash makes them literal."""
    out = []
    for token in re.findall(r"\\[*?\\]|\*+|.", value, re.DOTALL):
        if token[0] == "*":
            out.append(".*")
        elif token == "?":
            out.append(".")
        else:
            out.append(re.escape(token[1:] if len(token) == 2 else token))
    return "".join(out)


def _regex(pattern: str, flags: int):
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise SigmaError(f"invalid regular expression: {exc}") from None


def _value_test(value: Any, modifiers: List[str]) -> Callable[[Optional[str]], bool]:
    if "exists" in modifiers:
        return lambda text: (text is not None) == bool(value)
    if value is None:
        return lambda text: text in (None, "", "-")
    if not isinstance(value, (str, int)):
        raise SigmaError(f"unsupported value {value!r}")
    text_value = str(value)
    if "cidr" in modifiers:
        return _cidr_test(text_value)
    if modifiers and modifiers[0] in ("lt", "lte", "gt", "gte"):
        return _number_test(modifiers[0], text_value)
    if "re" in modifiers:
        rx = _regex(text_value, re.IGNORECASE if "i" in modifiers else 0)
        return lambda text: text is not None and rx.search(text) is not None
    return _glob_test(text_value, modifiers)


def _glob_test(value: str, modifiers: List[str]) -> Callable[[Optional[str]], bool]:
    head = "" if {"contains", "endswith"} & set(modifiers) else r"\A"
    tail = "" if {"contains", "startswith"} & set(modifiers) else r"\Z"
    # One pattern with a ".*" per star could run long on a hostile line, so the parts
    # between the stars are looked up one after the other.
    flags = re.DOTALL | (0 if "cased" in modifiers else re.IGNORECASE)
    parts = _wildcards(value).split(".*") if "*" in value else [_wildcards(value)]
    if len(parts) == 1:
        rx = _regex(head + parts[0] + tail, flags)
        return lambda text: text is not None and rx.search(text) is not None
    first = _regex(head + parts[0], flags)
    middle = [_regex(p, flags) for p in parts[1:-1] if p]
    last = _regex(parts[-1] + tail, flags)

    def test(text: Optional[str]) -> bool:
        if text is None:
            return False
        pos = 0
        for rx in (first, *middle, last):
            m = rx.search(text, pos)
            if not m:
                return False
            pos = m.end()
        return True
    return test


def _cidr_test(value: str) -> Callable[[Optional[str]], bool]:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise SigmaError(str(exc)) from None

    def test(text: Optional[str]) -> bool:
        try:
            address = ipaddress.ip_address(text or "")
        except ValueError:
            return False
        return address.version == network.version and address in network
    return test


def _number_test(op: str, value: str) -> Callable[[Optional[str]], bool]:
    try:
        limit = float(value)
    except ValueError:
        raise SigmaError(f"{value!r} is not a number") from None
    compare = {"lt": limit.__gt__, "lte": limit.__ge__, "gt": limit.__lt__, "gte": limit.__le__}[op]

    def test(text: Optional[str]) -> bool:
        try:
            return compare(float(text or "")) is True
        except ValueError:
            return False
    return test


# --------------------------------------------------------------------------- #
# Selections
# --------------------------------------------------------------------------- #

_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "i", "cased", "cidr", "exists", "lt", "lte", "gt", "gte"}


def _field_test(name: str, value: Any) -> Test:
    field, *modifiers = name.split("|")
    unknown = set(modifiers) - _MODIFIERS
    if unknown:
        raise SigmaError(f"modifier {', '.join(sorted(unknown))} is not supported")
    if not field:
        return _keywords(value, modifiers)
    read = _FIELDS.get(field.lower())
    if read is None:
        raise SigmaError(f"an access log has no field {field}")
    tests = [_value_test(v, modifiers) for v in (value if isinstance(value, list) else [value])]
    if not tests:
        raise SigmaError(f"{field} has no values")
    combine = all if "all" in modifiers else any
    return lambda ev: combine(t(read(ev)) for t in tests)


def _keywords(value: Any, modifiers: List[str]) -> Test:
    """Words looked for anywhere in the line, as it was written."""
    words = value if isinstance(value, list) else [value]
    if not words:
        raise SigmaError("empty keyword list")
    if set(modifiers) - {"contains", "all", "cased", "re", "i"}:
        raise SigmaError("keywords do not support these modifiers")
    tests = [_value_test(w, modifiers if "re" in modifiers else ["contains", *modifiers]) for w in words]
    combine = all if "all" in modifiers else any
    return lambda ev: combine(t(ev.raw) for t in tests)


def _selection(body: Any) -> Test:
    if isinstance(body, dict):
        if not body:
            raise SigmaError("empty selection")
        fields = [_field_test(str(k), v) for k, v in body.items()]
        return lambda ev: all(t(ev) for t in fields)
    if isinstance(body, list) and body and all(isinstance(b, dict) for b in body):
        options = [_selection(b) for b in body]
        return lambda ev: any(t(ev) for t in options)
    if isinstance(body, list) and any(isinstance(b, (dict, list)) for b in body):
        raise SigmaError("a list may hold words or maps, not both")
    return _keywords(body, [])


# --------------------------------------------------------------------------- #
# Conditions
# --------------------------------------------------------------------------- #

class _Condition:
    """selection and not 1 of filter_*"""

    def __init__(self, text: str, selections: Dict[str, Test]):
        self._selections = selections
        self._tokens = re.findall(r"[()]|[^\s()]+", text)
        if "|" in text:
            raise SigmaError("aggregation is not supported")
        self._depth = 0

    def build(self) -> Test:
        test = self._either()
        if self._tokens:
            raise SigmaError(f"unexpected {self._tokens[0]!r} in condition")
        return test

    def _peek(self) -> str:
        return self._tokens[0].lower() if self._tokens else ""

    def _take(self) -> str:
        if not self._tokens:
            raise SigmaError("condition ends too early")
        return self._tokens.pop(0)

    def _either(self) -> Test:
        tests = [self._both()]
        while self._peek() == "or":
            self._take()
            tests.append(self._both())
        return tests[0] if len(tests) == 1 else lambda ev: any(t(ev) for t in tests)

    def _both(self) -> Test:
        tests = [self._single()]
        while self._peek() == "and":
            self._take()
            tests.append(self._single())
        return tests[0] if len(tests) == 1 else lambda ev: all(t(ev) for t in tests)

    def _single(self) -> Test:
        self._depth += 1
        if self._depth > 200:
            raise SigmaError("condition is too long")
        token = self._take()
        if token.lower() == "not":
            inner = self._single()
            return lambda ev: not inner(ev)
        if token == "(":
            grouped = self._either()
            if self._take() != ")":
                raise SigmaError("a bracket is not closed")
            return grouped
        if token.lower() in ("1", "any", "all") and self._peek() == "of":
            self._take()
            return self._several(all if token.lower() == "all" else any, self._take())
        if token not in self._selections:
            raise SigmaError(f"condition names {token!r}, which is not defined")
        return self._selections[token]

    def _several(self, combine: Callable, names: str) -> Test:
        if names.lower() == "them":
            chosen = [t for n, t in self._selections.items() if not n.startswith("_")]
        else:
            rx = re.compile(_wildcards(names))
            chosen = [t for n, t in self._selections.items() if rx.fullmatch(n)]
        if not chosen:
            raise SigmaError(f"nothing is called {names!r}")
        return lambda ev: combine(t(ev) for t in chosen)


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #

def rule_heading(document: Dict[str, Any], source: str) -> Tuple[str, str, Severity]:
    """(title, technique, severity)"""
    title = str(document.get("title") or source or "untitled")
    slug = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")[:60]
    return title, slug or "rule", _LEVELS.get(str(document.get("level")).lower(), Severity.MEDIUM)


def compile_rule(rule: Any, source: str = "") -> Rule:
    """Raises :class:`SigmaError` if the rule cannot be applied to an access log."""
    if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
        raise SigmaError("not a detection rule")
    logsource = rule.get("logsource")
    if not isinstance(logsource, dict) or logsource.get("category") != "webserver":
        raise SigmaError("not for web server access logs")
    detection = dict(rule["detection"])
    condition = detection.pop("condition", None)
    if "timeframe" in detection:
        raise SigmaError("timeframe is not supported")
    selections = {str(name): _selection(body) for name, body in detection.items()}
    conditions = condition if isinstance(condition, list) else [condition]
    if not conditions or not all(isinstance(c, str) for c in conditions):
        raise SigmaError("no condition")
    tests = [_Condition(c, selections).build() for c in conditions]
    title, slug, severity = rule_heading(rule, source)
    return Rule(title, slug, severity, source, lambda ev: any(t(ev) for t in tests),
                str(rule.get("name") or ""), str(rule.get("id") or ""))


def _files(paths: Iterable[str]) -> List[Path]:
    out: List[Path] = []
    for item in map(Path, paths):
        if item.is_dir():
            out += sorted(p for p in item.rglob("*") if p.suffix in (".yml", ".yaml") and p.is_file())
        else:
            out.append(item)
    return out


def _documents(path: Path) -> List[Any]:
    with open(path, "rb") as fh:
        data = fh.read(_MAX_RULE_BYTES + 1)
    if len(data) > _MAX_RULE_BYTES:
        raise SigmaError("file is too large")
    return load_all(data.decode("utf-8"))


def _hush(rules: List[Rule], correlations: List[Correlation]) -> List[Rule]:
    """Rules that only serve a correlation do not report on their own."""
    loud = {r for c in correlations if c.generate for r in c.rules}
    quiet = {r for c in correlations for r in c.rules} - loud
    return [replace(r, alert=False) if r in quiet else r for r in rules]


def load_rules(paths: Iterable[str]) -> Tuple[List[Union[Rule, Correlation]], List[str]]:
    """Read rule files and folders. Returns the usable rules, and one line for each
    rule that was left out. A path that does not exist raises :class:`OSError`."""
    from .correlation import compile_correlation    # that module builds on this one

    rules: List[Rule] = []
    waiting: List[Tuple[str, str, Dict[str, Any]]] = []     # correlations may come before their rules
    skipped: List[str] = []
    for path in _files(paths):
        try:
            documents = _documents(path)
        except ValueError as exc:               # includes SigmaError, YamlError and bad UTF-8
            skipped.append(f"{path}: {exc}")
            continue
        for number, document in enumerate(documents, 1):
            place = f"{path}{f' (document {number})' if len(documents) > 1 else ''}"
            if isinstance(document, dict) and "correlation" in document:
                waiting.append((place, path.name, document))
                continue
            try:
                rules.append(compile_rule(document, path.name))
            except SigmaError as exc:
                skipped.append(f"{place}: {exc}")
    correlations: List[Correlation] = []
    for place, name, document in waiting:
        try:
            correlations.append(compile_correlation(document, rules, name))
        except SigmaError as exc:
            skipped.append(f"{place}: {exc}")
    return [*_hush(rules, correlations), *correlations], skipped
