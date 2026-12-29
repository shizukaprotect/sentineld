"""
Known harmless hits that should not be reported.

    sentineld logs access.log --ignore "sqli/quote_comment path=/search param=q"
    sentineld scan GET "/docs?t=<script>" --ignore-file harmless.txt

An entry names a technique as the output does, ``category/technique``, and may narrow it:

    path=/search        requests for this path only; a trailing * covers everything below it
    param=q             only what the parameter, form field or JSON key of this name causes

A file holds one entry per line; ``#`` starts a comment. An entry that is misspelt or can
never apply raises :class:`ValueError`, because an exception that silently does nothing is as
bad as one that silently covers too much. What is ignored is counted in ``IgnoreList.counts``.
"""

from __future__ import annotations

import difflib
import json
import re
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional
from urllib.parse import unquote_plus

from .signatures import _CLASSES, _decode_and_fold, Finding

# What an entry may be narrowed to: findings about a parameter, about one request, or
# about everything an address did.
_PARAM, _REQUEST, _ADDRESS = "param", "request", "address"

_EVASION = ("multi_layer_url_encoding", "versioned_sql_comment", "inline_sql_comment", "overlong_utf8", "encoded_dot_segment",
            "null_byte", "whitespace_obfuscation", "hex_unicode_encoding", "mixed_case_keyword")
_FROM_LOGS = {
    "recon/bare_or_missing_ua": _REQUEST, "recon/malformed_request": _REQUEST, "score/request_score": _REQUEST,
    "recon/request_burst": _ADDRESS, "recon/path_enumeration": _ADDRESS, "recon/fuzzing_404s": _ADDRESS,
    "auth/password_guessing": _ADDRESS, "auth/credential_spray": _ADDRESS,
    "auth/likely_password_guessing": _ADDRESS, "auth/likely_credential_spray": _ADDRESS,
}


def known_techniques() -> Dict[str, str]:
    """Every technique that may be named, with what it can be narrowed to."""
    from .log_analyzer import _AUTOMATION_UA    # that module uses this one

    names = {f"evasion/{t}": _PARAM for t in _EVASION}
    names.update({f"{category}/{sig[0]}": _PARAM for category, sigs in _CLASSES for sig in sigs})
    names["model/attack_like_value"] = _PARAM       # sentineld.ml
    names.update({f"recon/automation_ua:{needle}": _REQUEST for needle, _, _ in _AUTOMATION_UA})
    return {**names, **_FROM_LOGS}


@dataclass(frozen=True)
class Entry:
    text: str
    name: str               # category/technique
    path: str = ""
    param: str = ""

    def covers(self, path: str) -> bool:
        if not self.path:
            return True
        # /docs/../admin is not below /docs, however the dots are written.
        if any(s.partition(";")[0].strip() == ".." for s in _decode_and_fold(path).replace("\\", "/").split("/")):
            return False
        return path.startswith(self.path[:-1]) if self.path.endswith("*") else path == self.path


def _options(words: List[str], text: str) -> Dict[str, str]:
    given: Dict[str, str] = {}
    for word in words:
        key, _, value = word.partition("=")
        if key not in ("path", "param") or not value or key in given:
            raise ValueError(f"cannot read {word!r} in {text!r}: expected path=/some/path or param=name, once each")
        given[key] = value
    path = given.get("path", "/")
    if not path.startswith("/") or "?" in path or "*" in path[:-1]:
        raise ValueError(f"path={path} in {text!r}: a path starts with /, has no query, and may have one * at its end")
    return given


def parse_entry(text: str, known: Dict[str, str]) -> Entry:
    """Raises :class:`ValueError` for an entry that is not understood or can never apply."""
    name, *options = text.split()
    if name not in known:
        close = difflib.get_close_matches(name, known, 1)
        raise ValueError(f"cannot ignore {name!r}: no such technique"
                         + (f"; did you mean {close[0]}?" if close else " (write category/technique, as in the output)"))
    given = _options(options, text)
    path, param = given.get("path", ""), given.get("param", "")
    if param and known[name] != _PARAM:
        raise ValueError(f"{name} is not about a parameter, so param= cannot apply")
    if path and known[name] == _ADDRESS:
        raise ValueError(f"{name} is about everything an address did, so path= cannot apply")
    return Entry(" ".join([name, *options]), name, path, param)


class IgnoreList:
    """
    *entries* are lines as described above; *sigma* the techniques of the Sigma rules in
    use, so that ``sigma/...`` entries can be checked too.
    """

    def __init__(self, entries: Iterable[str], sigma: Iterable[str] = (), sigma_aggregates: Iterable[str] = ()):
        known = known_techniques()
        known.update({f"sigma/{t}": _ADDRESS for t in sigma_aggregates})
        known.update({f"sigma/{t}": _REQUEST for t in sigma})
        self._entries: Dict[str, List[Entry]] = {}
        for text in entries:
            if not text.strip():
                raise ValueError("an empty entry ignores nothing")
            entry = parse_entry(text, known)
            self._entries.setdefault(entry.name, []).append(entry)
        self.counts: Counter = Counter()        # entry -> findings it kept out of the report

    def __bool__(self) -> bool:
        return bool(self._entries)

    def keep(self, findings: List[Finding], target: str = "",
             without: Optional[Callable[[FrozenSet[str]], List[Finding]]] = None) -> List[Finding]:
        """
        The findings that no entry covers. *without* scans the same text again as if it did
        not have the named parameters: a finding is ignored for a parameter only if it is
        gone then, so that the same attack in another place is still reported.
        """
        if not any(f"{f.category}/{f.technique}" in self._entries for f in findings):
            return findings
        path = target.partition("?")[0]
        rescans: Dict[FrozenSet[str], Dict[tuple, Finding]] = {}
        out = []
        for f in findings:
            entries = [e for e in self._entries.get(f"{f.category}/{f.technique}", ()) if e.covers(path)]
            whole = next((e for e in entries if not e.param), None)
            if whole:
                self.counts[whole.text] += 1
                continue
            if not entries or without is None:
                out.append(f)
                continue
            names = frozenset(e.param for e in entries)
            if names not in rescans:
                rescans[names] = {(r.category, r.technique): r for r in without(names)}
            left = rescans[names].get((f.category, f.technique))
            if left is None:
                self.counts[entries[0].text] += 1
            else:
                out.append(left)
        return out


def read_entries(path: str) -> List[str]:
    """The entries of a file, without its comments and blank lines."""
    with open(path, encoding="utf-8") as fh:
        lines = (re.sub(r"(?:^|\s)#.*", "", line).strip() for line in fh)
        return [line for line in lines if line]


# --------------------------------------------------------------------------- #
# A request without some of its parameters
# --------------------------------------------------------------------------- #

_JSON_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"(\s*:\s*)?', re.DOTALL)


def _drop_pairs(query: str, names: FrozenSet[str]) -> str:
    return "&".join(part for part in query.split("&") if unquote_plus(part.partition("=")[0]) not in names)


def target_without(target: str, names: FrozenSet[str]) -> str:
    path, mark, query = target.partition("?")
    return path + mark + _drop_pairs(query, names)


def body_without(body: str, names: FrozenSet[str]) -> str:
    """Drops form fields, and empties the values of JSON keys. Everything else keeps its
    spelling: writing the JSON anew would undo any disguise in the other values."""
    text = body.strip()
    if text[:1] in ("{", "["):
        try:
            json.loads(text)
        except (ValueError, RecursionError):
            return body
        return _empty_values(text, names)
    return _drop_pairs(text, names) if "=" in text and "\n" not in text else body


def _empty_values(text: str, names: FrozenSet[str]) -> str:
    decoder = json.JSONDecoder()
    out: List[str] = []
    pos = 0
    for m in _JSON_STRING.finditer(text):
        if m.start() < pos or not m[2] or json.loads(f'"{m[1]}"') not in names:
            continue
        out += [text[pos:m.end()], '""']
        pos = decoder.raw_decode(text, m.end())[1]
    return "".join(out) + text[pos:]
