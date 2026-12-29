"""
Signature engine — detect malicious web payloads and the evasion tricks that
automated mutators apply to slip past a WAF.

This module is purely a *detector*. It never produces attack strings; it takes
request data you already received and tells you whether it looks hostile and
which technique was used.

Detection pipeline for each input value:

  1. Normalise   : iteratively URL-decode (including overlong UTF-8), resolve
                   HTML entities and \\u/\\x escapes, collapse obfuscating comments
                   and whitespace, and lower-case, so an obfuscated payload is
                   compared on the same footing as a plain one.
  2. Evasion     : flag the obfuscation itself (double-encoding, versioned
                   SQL comments, null bytes, mixed-case keywords, ...), because
                   benign traffic rarely needs it. Tricks that legitimate
                   traffic does use (nested encoding in redirect URLs, comments
                   in code) are LOW unless they were hiding an attack.
  3. Attack class: match normalised text against SQLi / NoSQL / LDAP / XSS /
                   command-injection / path-traversal / SSTI / JNDI / XXE / SSRF
                   / CRLF / unsafe deserialisation / prototype pollution
                   signatures.

A technique may be listed more than once, strongest form first: the shape an
attack needs scores high, a mention that also occurs in ordinary text scores low.
``benchmarks/`` measures the effect of any change made here.

Each hit is returned as a :class:`Finding`.
"""

from __future__ import annotations

import base64
import html
import json
import re
import unicodedata
from dataclasses import dataclass, field
from enum import IntEnum
from itertools import chain
from operator import add
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import unquote, unquote_plus

if TYPE_CHECKING:
    from .exceptions import IgnoreList


class Severity(IntEnum):
    """Ordered so findings can be sorted/filtered by threshold."""

    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40
    CRITICAL = 50

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.name


@dataclass
class Finding:
    """A single detection result."""

    category: str          # "evasion", or an attack class from _CLASSES, e.g. "sqli"
    technique: str         # short machine-ish label, e.g. "versioned_sql_comment"
    severity: Severity
    description: str
    where: str = ""        # which field matched (e.g. "query", "body", "User-Agent")
    evidence: str = ""     # the offending snippet (truncated)
    tags: List[str] = field(default_factory=list)

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        loc = f" [{self.where}]" if self.where else ""
        return f"{self.severity.name:<8} {self.category}/{self.technique}{loc}: {self.description}"


# --------------------------------------------------------------------------- #
# Normalisation helpers
# --------------------------------------------------------------------------- #

_MAX_DECODE_ROUNDS = 5
# Comment delimiters. A versioned comment (/*!50000 KEYWORD */) is executed by
# MySQL, so its content is kept; a plain one (un/**/ion) is dropped.
_COMMENT_TOKEN = re.compile(r"/\*!\d*|/\*|\*/")
# runs of obfuscating whitespace controls
_WS_RUN = re.compile(r"[\t\n\r\f\v\x00]+")
# any whitespace run; collapsing it keeps the signatures' \s* linear
_ANY_WS = re.compile(r"[\s\x00]+")


def _replace_comments(text: str, versioned_sep: str, plain_sep: str) -> str:
    """Drop plain comments and unwrap versioned ones, in a single linear pass."""
    if "/*" not in text and "*/" not in text:
        return text
    out: List[str] = []
    pos = 0
    in_versioned = False
    can_close = True          # False once no "*/" is left, to avoid rescanning
    while True:
        m = _COMMENT_TOKEN.search(text, pos)
        if not m:
            break
        token = m.group()
        out.append(text[pos:m.start()])
        pos = m.end()
        if token.startswith("/*!"):
            in_versioned = True
            out.append(versioned_sep)
        elif token == "*/":
            out.append(versioned_sep if in_versioned else token)
            in_versioned = False
        else:
            end = text.find("*/", pos) if can_close else -1
            if end < 0:
                can_close = False
                out.append(token)
            else:
                out.append(plain_sep)
                pos = end + 2
    out.append(text[pos:])
    return "".join(out)


def _count_encoding_layers(raw: str) -> int:
    """How many percent-decode passes change the string (= encoding depth).

    '+' is left alone here: decoding it as a space would count the ordinary
    value "%2B90555" as two layers."""
    layers = 0
    cur = raw
    if "%" not in raw:
        return 0
    for _ in range(_MAX_DECODE_ROUNDS):
        dec = unquote(cur)
        if dec == cur:
            break
        layers += 1
        cur = dec
    return layers


# Bytes that only a broken decoder turns into ASCII: overlong UTF-8 (%c0%ae = "."),
# its malformed relatives (%c0%2e, %c1%1c), and IIS-style %uXXXX.
_OVERLONG = re.compile(r"%(?:c([01])%([0-9a-f]{2})|(?:e0%8|f0%80%8|f8%80%80%8|fc%80%80%80%8)([01])%([89ab][0-9a-f])"
                       r"|u([0-9a-f]{4})|c0(?=\.)|bg%qf)", re.IGNORECASE)
# The two digits after a percent sign, themselves encoded and each with one sign too many: %%32%%66 = %2f.
_SPLIT_PERCENT = re.compile(r"%%(3[2-7])%{1,2}(3[0-9]|[46][1-6])", re.IGNORECASE)
_LONG_ENTITY = re.compile(r"&#(?:x[0-9a-f]{40,}|[0-9]{40,});?", re.IGNORECASE)
_BACKSLASH_ESCAPE = re.compile(r"\\(?:u([0-9a-f]{4})|x([0-9a-f]{2}))", re.IGNORECASE)
# Look-alikes that NFKC leaves alone. U+560A/U+560D truncate to LF/CR.
_LOOKALIKES = str.maketrans({"\u3002": ".", "\u2215": "/", "\u2044": "/", "\u2216": "\\", "\uefc8": "/", "\uf025": "/", "\u560a": "\n", "\u560d": "\r",
                             "\u2039": "<", "\u203a": ">", "\xab": "<", "\xbb": ">"})


# Some decoders keep only the low bits, drop half a character, or count on after "f": %bg%qf = %c0%af.
_BROKEN = {"%c1%af": "/", "%c0": "", "%bg%qf": "/"}


def _overlong_char(m) -> str:
    if m[5]:
        return chr(int(m[5], 16))
    known = _BROKEN.get(m[0].lower())
    if known is not None:
        return known
    lead, last = (m[1], m[2]) if m[1] else (m[3], m[4])
    return chr(int(lead) << 6 | int(last, 16) & 0x3F)


def _decode_and_fold(raw: str) -> str:
    """Fully URL-decode, resolve HTML entities and backslash escapes, then apply
    Unicode compatibility folding + lower-case.
    (Full-width 'ＳＥＬＥＣＴ' -> 'select', double-encoding peeled off.)"""
    cur = raw
    for _ in range(_MAX_DECODE_ROUNDS):
        if "%" not in cur:
            cur = cur.replace("+", " ")
            break
        if "%%" in cur:
            cur = _SPLIT_PERCENT.sub(lambda m: f"%{chr(int(m[1], 16))}{chr(int(m[2], 16))}", cur)
        dec = unquote_plus(_OVERLONG.sub(_overlong_char, cur))
        if dec == cur:
            break
        cur = dec
    if "&" in cur:
        # int() refuses thousands of digits; no character needs more than seven.
        cur = html.unescape(_LONG_ENTITY.sub("\ufffd", cur))
        if "&#" in cur or "&lt;" in cur:        # encoded twice
            cur = html.unescape(_LONG_ENTITY.sub("\ufffd", cur))
    if "\\" in cur:
        cur = _BACKSLASH_ESCAPE.sub(lambda m: chr(int(m[1] or m[2], 16)), cur)
    if not cur.isascii():
        cur = unicodedata.normalize("NFKC", cur.translate(_LOOKALIKES))
    return cur.lower()


def normalize(raw: str) -> str:
    """
    Canonical form for signature matching: decode, fold, keep the content of
    versioned SQL comments, drop plain comments (joining split keywords), and
    collapse whitespace.
    """
    cur = _decode_and_fold(raw)
    # keep executed keywords (with boundaries); un/**/ion -> union
    cur = _replace_comments(cur, versioned_sep=" ", plain_sep="")
    cur = _WS_RUN.sub(" ", cur)
    return cur


def _norm_forms(folded: str):
    """
    Given a decoded and folded value, return the normalised forms a signature should be matched against:

      - spaced  : versioned comments -> ' keyword ', plain comments -> '' then
                  whitespace collapsed (the main form).
      - stripped: ALL comments removed entirely, so keyword-splitting with a
                  plain comment between complete keywords (UNION/**/SELECT) still
                  reduces to an adjacent match the spaced form may have spaced out.

    Matching against both avoids a single trick defeating detection.
    """
    # spaced: comments become a space -> separates two complete keywords
    #         (UNION/**/SELECT -> "union select").
    spaced = _ANY_WS.sub(" ", _replace_comments(folded, " ", " "))
    if "/*" not in folded and "*/" not in folded:
        return spaced, spaced
    # stripped: comments removed entirely -> rejoins a split keyword
    #           (un/**/ion -> "union", <sc/**/ript> -> "<script>").
    stripped = _ANY_WS.sub(" ", _replace_comments(folded, "", ""))
    return spaced, stripped


# --------------------------------------------------------------------------- #
# Evasion signatures — operate on the RAW value
# --------------------------------------------------------------------------- #

# Keywords worth checking for case-randomisation obfuscation.
_CASE_KEYWORDS = frozenset({
    "select", "union", "script", "alert", "onerror", "where",
    "insert", "update", "concat", "or", "and", "from",
})
_ALPHA_TOKEN = re.compile(r"[A-Za-z]{2,}")


def _has_mixed_case_keyword(raw: str) -> bool:
    """
    True if a known keyword appears in *alternating* case (sElEcT, uNiOn).

    Plain forms — all-lower (select), all-upper (UNION) and Title case (Select) —
    are NOT flagged, so ordinary text and normal SQL don't trip this.
    """
    if raw == raw.lower():
        return False
    for tok in _ALPHA_TOKEN.findall(raw):
        if tok.lower() in _CASE_KEYWORDS:
            has_upper = any(c.isupper() for c in tok)
            has_lower = any(c.islower() for c in tok)
            if has_upper and has_lower and not tok.istitle():
                return True
    return False


# A comment wedged between two word characters: un/**/ion, 1/*x*/or
# Never valid UTF-8, nor a character of the common legacy East Asian encodings.
_BAD_UTF8 = re.compile(r"%(?:25)*(?:c[01]%(?:25)*(?:1c|2[ef]|5[ce]|a[ef]|[89g-z]\w)|e0%(?:25)*80%|f0%(?:25)*80%|f8%(?:25)*80%|fc%(?:25)*80%)",
                       re.IGNORECASE)
# Clients resolve dot segments before they send a path, also encoded ones. "..%2f" is not one
# to them, and climbs only once a server decodes it.
_DOT = r"%(?:25)*2e"
_ENCODED_CLIMB = re.compile(r"/(?:[^?\s]{0,1000}?/)?(?:(?:\.|" + _DOT + r"){2}%(?:25)*(?:2f|5c)|(?:" + _DOT + r"(?:\.|" + _DOT + r")|\." + _DOT + r")(?:[/;?]|$))",
                            re.IGNORECASE)
_SPLITTING_COMMENT = re.compile(r"\w/\*[^*]{0,40}\*/\w")


def _scan_comments(raw: str, where: str, hides_attack: bool) -> List[Finding]:
    if "/*!" in raw:
        return [Finding(
            # Minified scripts and styles keep their licence in /*! ... */ too.
            "evasion", "versioned_sql_comment",
            Severity.HIGH if hides_attack or re.search(r"/\*!\d{5}", raw) else Severity.LOW,
            "MySQL versioned comment /*!...*/ used to smuggle keywords past filters.",
            where, raw[:120], tags=["waf-bypass", "sqli"],
        )]
    if 0 <= raw.find("/*") <= raw.rfind("*/") - 2:
        return [Finding(
            "evasion", "inline_sql_comment",
            Severity.MEDIUM if hides_attack or _SPLITTING_COMMENT.search(raw) else Severity.LOW,
            "Inline /* */ comment used to break up keywords.",
            where, raw[:120], tags=["waf-bypass", "sqli"],
        )]
    return []


def _scan_escapes(raw: str, where: str) -> List[Finding]:
    """Percent escapes and bytes that no ordinary client sends."""
    out: List[Finding] = []
    if "%" in raw and _BAD_UTF8.search(raw):
        out.append(Finding(
            "evasion", "overlong_utf8", Severity.MEDIUM,
            "Overlong or malformed UTF-8 bytes used to disguise '.', '/' or '\\'.",
            where, raw[:120], tags=["waf-bypass"],
        ))

    if raw[0] == "/" and "%" in raw and _ENCODED_CLIMB.match(raw):
        out.append(Finding(
            "evasion", "encoded_dot_segment", Severity.MEDIUM,
            "Path with an encoded '..' or '../', which no browser sends.",
            where, raw[:120], tags=["waf-bypass"],
        ))

    if "%00" in raw or "\x00" in raw:
        out.append(Finding(
            "evasion", "null_byte", Severity.HIGH,
            "Null byte present — used to truncate values and bypass checks.",
            where, raw[:120], tags=["waf-bypass"],
        ))
    return out


def _scan_evasion(raw: str, where: str, hides_attack: bool) -> List[Finding]:
    """``hides_attack``: an attack signature matched once the value was decoded."""
    out: List[Finding] = []

    layers = _count_encoding_layers(raw)
    if layers >= 2:
        out.append(Finding(
            # A URL inside a URL parameter is legitimately encoded once per level.
            "evasion", "multi_layer_url_encoding", Severity.HIGH if hides_attack else Severity.LOW,
            f"Value is URL-encoded {layers} times — a WAF-bypass trick, or a nested URL.",
            where, raw[:120], tags=["waf-bypass"],
        ))

    out += _scan_comments(raw, where, hides_attack)

    out += _scan_escapes(raw, where)

    lower = raw.lower()
    # whitespace-control obfuscation inside an otherwise printable value
    if ("%0" in raw and re.search(r"%0[9abcd]", lower)) or _WS_RUN.search(raw):
        out.append(Finding(
            "evasion", "whitespace_obfuscation", Severity.LOW,
            "Encoded tab/newline whitespace used to split tokens.",
            where, raw[:120], tags=["waf-bypass"],
        ))

    if ("0x" in lower and re.search(r"0x[0-9a-f]{4,}", lower)) or ("\\u00" in lower and re.search(r"\\u00[0-9a-f]{2}", lower)):
        out.append(Finding(
            "evasion", "hex_unicode_encoding", Severity.LOW,
            "Hex/Unicode literal encoding used to hide characters.",
            where, raw[:120], tags=["waf-bypass"],
        ))

    if _has_mixed_case_keyword(raw):
        out.append(Finding(
            "evasion", "mixed_case_keyword", Severity.LOW,
            "Randomised keyword casing (e.g. sElEcT) to dodge naive filters.",
            where, raw[:120], tags=["waf-bypass"],
        ))

    return out


# --------------------------------------------------------------------------- #
# Attack-class signatures — operate on the NORMALISED value
# --------------------------------------------------------------------------- #

class _Seq:
    """Match a sequence of patterns in order. Equivalent to ``a.*b`` but linear:
    a lazy ``.*`` restarts from every opener, so "{{{{..." could pin the CPU."""

    def __init__(self, *patterns: str):
        self._parts = [re.compile(p) for p in patterns]

    def search(self, text: str):
        pos, m = 0, None
        for rx in self._parts:
            m = rx.search(text, pos)
            if not m:
                return None
            pos = m.end()
        return m


class _SplitCommand:
    """Find a shell command written with quotes or backslashes inside the word
    (w'h'oami, c\\url): the shell drops them, a keyword filter does not."""

    _WORD = re.compile(r"(?<![\w'\"\\])[a-z]{1,10}(?:(?:''|\"\"|\\|\$@|'[a-z]{1,8}'|\"[a-z]{1,8}\")[a-z]{0,10}){1,6}(?![\w'\"\\])"
                       r"|(?<![\w'\"\\])(?:'[a-z]{1,8}'|\"[a-z]{1,8}\")[a-z]{1,10}(?![\w'\"\\])")
    _NOISE = re.compile(r"['\"\\]|\$@")

    def __init__(self, *commands: str):
        self._commands = frozenset(commands)

    def search(self, text: str):
        return next((m for m in self._WORD.finditer(text) if self._NOISE.sub("", m.group()) in self._commands), None)


class _Unless:
    """A pattern that is not looked for in a text with a certain beginning. It counts all the same where
    the text up to the match leaves a quote open, since that beginning may be a decoy, and where the text
    does not close all its brackets: that is no statement, but a piece to put into one."""

    def __init__(self, beginning: str, pattern: str):
        self._beginning = re.compile(beginning)
        self.pattern = re.compile(pattern)

    def search(self, text: str):
        m = self.pattern.search(text)
        if not m or not self._beginning.match(text):
            return m
        before = text[:m.start()]
        cut_off = text.count("(") > text.count(")")
        return m if cut_off or before.count("'") % 2 or before.count('"') % 2 else None


class _Climb:
    """Steps out of a directory, but not a relative link or import: ![a](../../../b.png). There the
    first step is part of a longer name, which no file system takes for a step."""

    _LINK = re.compile(r"(?:\]\(\s?|\b(?:src|href|poster)\s?=\s?[\"']|\b(?:from|import)\s?[\"']|\b(?:require|import)\s?\(\s?[\"'])$")

    def __init__(self, pattern: str):
        self.pattern = re.compile(pattern)
        self._steps = re.compile(r"[/\\.]*")

    def search(self, text: str):
        pos = 0
        while True:
            m = self.pattern.search(text, pos)
            if not m or not self._LINK.search(text[max(0, m.start() - 20):m.start()]):
                return m
            steps = self._steps.match(text, m.start())
            pos = steps.end() if steps else m.end()


class _Containing:
    """A pattern that cannot match unless the text contains one of the strings in *any_of*
    (separated by "|"). A shorter way to give a signature its only condition, see _NEEDS."""

    def __init__(self, any_of: str, pattern: str):
        self.any_of = any_of.split("|")
        self.pattern = re.compile(pattern)


class _JoinedText:
    """Find a name that only appears once the pieces of a text are put together: 'al' + 'ert'."""

    _SEAM = re.compile(r"(?<=[\w:.])(['\"`])[ +]{1,3}(?:(?:''|\"\"|``)[ +]{1,3}){0,8}\1(?=[\w:.])")

    def __init__(self, pattern: str):
        self.pattern = re.compile(pattern)

    def search(self, text: str):
        if not self._SEAM.search(text):
            return None
        known = {m.group() for m in self.pattern.finditer(text)}
        return next((m for m in self.pattern.finditer(self._SEAM.sub("", text)) if m.group() not in known), None)


class _FilledCommand(_SplitCommand):
    """The same with something inside the word that expands to nothing: c$*at, wh${x}oami,
    who$()ami, and ^ in a Windows shell (p^ower^shell)."""

    _FILL = r"(?:\$(?:[*?!\d-]|\{[a-z_@*]\w{0,20}\}|\(\s?\))|``|\^)"
    _WORD = re.compile(r"(?<![\w$^`])(?:" + _FILL + r")?[a-z]{1,10}(?:" + _FILL + r"[a-z]{1,10}){1,8}(?![\w^`])|(?<![\w$^`])[a-z]{2,10}(?:\$\(\s?\)|``)(?=\s)"
                       r"|(?<![\w$^`/])" + _FILL + r"[a-z]{2,10}(?![\w^`])")
    _NOISE = re.compile(_FILL)

    def search(self, text: str):
        return super().search(text) if "$" in text or "^" in text or "``" in text else None


# (technique, matcher with .search(), severity, description)
#
# Keep every pattern linear: no unbounded quantifier may be followed by one that
# can match the same characters, and gaps are either bounded or cannot cross the
# character that starts the pattern. tests/test_regressions.py feeds each hostile units.

# A value ends at the end of the text or at the next query parameter.
_END = r"\s*(?:$|&[\w.\[\]-]{1,40}=)"
_NUM = r"[\s('\"!~+-]*\d+['\")\s]*"
_QUOTED = r"""(?:'[^']{0,40}'|"[^"]{0,40}")"""
# The first quote in the value closes the string that the application put around it. In
# ordinary text a word follows an opening quote, so what follows here is telling.
_BREAK = r"^[^'\"]{0,300}['\"][\s)]*"
_JOIN = r"(?:(?:x?or|and|having|where)\b|\|\||&&)[\s(]*(?:not\b[\s(]*)?"
_OPERAND = r"(?:@{0,2}[\w.$`\[\]]{1,60}(?:\s?\([^()]{0,60}\))?|" + _QUOTED + r")"
_COMMENT = r"(?:--|\#|/\*)"
_CUT_OFF = _COMMENT + r"[\s+-]*" + _END

# A statement from its first word on is a query that somebody shows; an injection continues one.
_WHOLE = r"\s?(?:create\s(?:table|database|index|view|or\sreplace)|select|insert\sinto|update\s\S{1,60}\sset|delete\sfrom|use\s\w{1,40}\s?;|with\s\w{1,40}\sas)\b"

_SQLI = [
    ("boolean_tautology",
     re.compile(r"(?<![a-z0-9_])(?:x?or|and|having)" + _NUM + r"(?:!?=|[<>]|r?like\b)[=>]?[\s('\"]*\d"
                r"|(?:\|\||&&)" + _NUM + r"=(?!=)[\s('\"]*\d"
                r"|(?<![a-z0-9_])(?:x?or|and|having)[\s(]*" + _QUOTED + r"[\s)]*(?:!?=(?!=)|[<>]=?|r?like\b)[\s(]*['\"]"
                r"|(?:\|\||&&)[\s(]*" + _QUOTED + r"[\s)]*=(?!=)[\s(]*['\"]"
                r"|(?<![a-z0-9_])or\s+(?P<name>\w{1,30})\s?=\s?(?P=name)\s?(?:--|\#|$)"
                r"|['\"][\s)]*(?:or|and|\|\||&&)[\s(]*(?:''|\"\")\s*[=&^*|+-]"
                r"|['\"][\s)]*(?:x?or|\|\|)[\s(]+(?:true|not false|\d+)[\s)]*(?:--|\#|/\*|;|$)"
                r"|(?<![a-z0-9_])or\s+true\s*(?:--|\#|/\*)"
                r"|(?<![a-z0-9_])(?:or|and)\s+(?:not\s+)?exists\s*\(\s*select\b"),
     Severity.HIGH,
     "Boolean tautology (OR 1=1) — authentication/logic bypass."),
    ("union_select",
     # MySQL also takes a no-break space, which arrives as a broken character, and 1e0union.
     _Unless(_WHOLE, r"(?:\b|(?<=\d))union[\s(\ufffd]+(?:(?:all|distinct)[\s(\ufffd]+(?:select\b|values\s?\()|values\s?\(\s?(?:['\"]|null\b|\d{1,6}\s?,)|select\ufffd"
                r"|select\b\s*(?:$|[^\sa-z]|(?:null|all|distinct|char|concat|version|user|database)\b"
                r"|[\w.`]{1,60}\s*(?:[,(]|from\b)))"),
     Severity.HIGH,
     "UNION SELECT — data exfiltration via SQL injection."),
    ("stacked_query",
     _Unless(_WHOLE, r";\s*(?:drop\s+(?:table|database|schema|user|view|index|procedure|function|login)\s"
                r"|insert\s+into\s+\S{1,80}\s*(?:\(|values\b|select\b)|update\s+\S{1,80}\s+set\s[^;=]{1,80}="
                r"|delete\s+from\s+\S{1,80}\s*(?:where\b|;|--|\#|$)"
                r"|create\s+(?:table|user|function|database|login|procedure|or\s+replace)\s"
                r"|alter\s+(?:table|user|login|database)\s|truncate\s+table\s"
                r"|exec(?:ute)?[\s(]+(?:master\b|xp_|sp_|immediate\b|@|')|shutdown\s*(?:--|;|$)|declare\s+@)"
                r"|^[^'\"]{0,300}['\"]\s*(?:insert\s+into|drop\s+table|create\s+user|delete\s+from|exec\s+\w)\s"),
     Severity.CRITICAL,
     "Stacked query attempting a destructive SQL statement."),
    ("subquery",
     _Unless(_WHOLE, r"\(\s*select\b\s*(?:[\d'\"(*@]|case\b|[\w.`]{1,60}\s*[(,]|[\w.,`\s]{1,80}\sfrom\s)"
                r"|;\s*select\s*(?:[\d'\"(]|(?:case|pg_sleep|sleep)\b)"),
     Severity.HIGH,
     "Nested SELECT inside a value (blind or error-based SQLi)."),
    ("sql_functions",
     re.compile(r"(?:^|=[\"']|[-=(,;+*/^|&!~<>%#]|\$\{|\b(?:x?or|and|not|select|when|then|else|by|having|where|in|r?like|div|mod|union|all|limit|return|begin|call|do|perform|if)\b)[\s@]*sleep\s*\(\s*(?:['\"]?[\d.]+\s*['\"]?\s*[-)*,/+]|\(|if\b|select\b)"
                r"|\bbenchmark\s*\(\s*\d+\s*,"
                r"|\b(?:pg_sleep|load_file|extractvalue|updatexml|randomblob|gtid_subset|xp_\w{1,40})\s*\("
                r"|\bwaitfor\s+(?:delay|time)\b|\b(?!dbms_output\b)(?:dbms|utl|ctxsys)_?\w{0,30}\.\w{1,40}\s*\("
                r"|\b(?:master\.\.|\bexec\s+)xp_\w"
                r"|\b(?:ascii|ord|hex|unhex|length|mid|substr|substring|elt|make_set)\s*\(\s*(?:\(\s*)?(?:select\b|(?:substr(?:ing)?|mid)\s?\(|0x)"),
     Severity.HIGH,
     "Time-based / out-of-band SQL function (blind SQLi probe)."),
    ("sql_functions",
     re.compile(r"\bcha?r\s*\(\s*(?:0x)?[0-9a-f]{1,4}\s*\)\s*(?:\+|\|\||,\s*ch)|\bconvert\s*\(\s*int\s*,"
                r"|\bcast\s*\([^()]{1,60}\bas\s+(?:int|numeric|signed)\b|\bprocedure\s+analyse\b|@@(?:version|hostname|servername|datadir)"
                r"|\bselect\s+(?:version|current_\w{1,20}|session_user|user|database)\s*[(;]"),
     Severity.MEDIUM,
     "SQL expression used to fingerprint or read a database."),
    ("sql_functions",
     re.compile(r"(?:^|[=;])\s?(?:exec(?:ute)?\s)?(?:xp_(?:cmdshell|dirtree|fileexist|reg(?:read|write))|sp_(?:oacreate|makewebtask|addextendedproc))\b"
                r"|(?<![.\w])sleep\s?\(\s?['\"]?\d{1,9}\s?(?:div|mod|%|\|)\s?\d"),
     Severity.MEDIUM,
     "SQL Server procedure that reaches the system, or a delay in an unusual form."),
    ("server_functions",
     re.compile(r"\b(?:lo_(?:import|export)|pg_(?:read_file|read_binary_file|ls_dir)|dblink(?:_connect)?|sys_(?:eval|exec)|load_extension"
                r"|openrowset|opendatasource)\s*\(\s*['\"]"),
     Severity.HIGH, "SQL function that reaches files, commands or another server."),
    # admin' and json_valid(id)-- : a condition built from the table's own data.
    ("blind_condition",
     re.compile(r"^[^'\"]{0,300}['\"][\s)]*(?:or|and|\|\||&&)\s+(?:not\s+)?(?:(?:json_\w{1,30}|(?:un)?likely|ascii|length|char_length|substr(?:ing)?"
                r"|isnull|ifnull|coalesce|exists|if)\s*\(|(?P<col>\w{1,30})\s+(?:not\s+)?(?:i?like|is|r?like|regexp|glob)\s+(?P=col)\b)"
                r"|\biif\s?\(\s?\(?\s?(?:select\b|\d+\s*=)|\bmake_set\s*\(\s*\d+\s*[=<>,]|\bgenerate_series\s*\(\s*\d+\s*,\s*\d{5,}"),
     Severity.HIGH, "Condition used to read data one yes/no answer at a time."),
    ("blind_condition",
     re.compile(r"['\")]\s?::\s?(?:jsonb?|regclass|int\d?|numeric|text)\b\s*(?:<@|@>|@\?|\?|\#>|->|[<>=]|\)|--|;|$)"
                r"|[\u2018\u2019]\s*(?:x?or|and)\s+[\u2018\u2019]?\w{1,20}[\u2018\u2019]?\s*=\s*[\u2018\u2019\d]"),
     Severity.MEDIUM, "Database cast or typographic quotes in a query condition."),
    ("blind_condition",
     re.compile(r"[}\]]\s?['\"]\s?(?:->>?|\#>>?|@>|<@|\?[|&]?)\s?(?:['\"]|array\s?\[)"
                r"|^[^'\"]{0,300}['\"][\s)]*(?:x?or|and)\s\d{1,12}\s?[<>=]"),
     Severity.MEDIUM, "JSON operator or bare comparison in a query condition."),
    ("schema_enumeration",
     re.compile(r"\binformation_schema\b|\bsqlite_master\b|\bsys(?:objects|columns|databases)\b|\bpg_catalog\b"
                r"|\b(?:all|user)_(?:tables|tab_columns)\b|\bmysql\.user\b|\brdb\$|\bsysibm\b"),
     Severity.MEDIUM,
     "Reference to a database system catalogue."),
    ("file_write",
     re.compile(r"\binto\s+(?:out|dump)file\b|\bload\s+data\s+(?:local\s+)?infile\b"), Severity.HIGH,
     "SQL statement reading or writing server files."),
    ("order_by_probe",
     re.compile(r"['\")\d]\s*(?:order|group)\s+by\s+(?:\d+\s*(?:,\s*\d+\s*){0,30}(?:--|\#|/\*|;|$|&\w)|[\w,`\s]{1,60}\shaving\s(?!(?:count|sum|avg|min|max)\s?\())"),
     Severity.MEDIUM,
     "ORDER BY / GROUP BY probe used to count columns."),
    # The first quote in the value closes the string and a comment ends the query.
    ("quote_comment",
     re.compile(r"^[^'\"]{0,300}['\"][\s)]*(?:--[\s+-]*|\#|/\*|;\s*(?:--|\#))" + _END), Severity.MEDIUM,
     "Quote followed by a comment terminator (admin'--)."),
    ("stacked_query",
     re.compile(r"(?:;|" + _BREAK + r")\s?(?:"
                r"begin\s(?:\w{1,30}\.\w{1,30}|execute\s+immediate|declare|null\s?;|(?:drop|delete|insert|update|exec)\s)"
                r"|(?:begin\s)?declare\s+(?:@\w|\w{1,30}\s+(?:var)?char)|(?:set|select)\s+@\w{1,30}\s?:?=|prepare\s+\w{1,30}\s+from\s"
                r"|set\s+global\s+\w{1,60}\s?=|call\s+\w[\w.]{0,60}\(|copy\s+(?!(?:it|them|this|that|these|those|all|files?)\s)[\w.]{1,60}(?:\s?\([^()]{0,80}\))?\s(?:from|to)\s(?:program\s?['$]|['/])"
                r"|copy\s?\(\s?select\b|create\s+(?:extension|trigger|role|materialized|temp(?:orary)?)\s|exec(?:ute)?\s+(?:sp_|xp_|master\b)"
                r"|grant\s+(?:all\s(?:privileges\s)?on\s|(?:connect|resource|dba)\sto\s|(?:select|execute|insert|create)\b[^;]{0,60}\s(?:to|on)\s)"
                r"|replace\s+into\s+[\w.`]{1,60}\s?(?:\(|values\b|select\b)|merge\s+into\s+[\w.`]{1,60}\s(?:\w{1,20}\s)?using\s[^;]{1,80}?\son\s?\("
                r"|handler\s+[\w.`]{1,60}\s+open\b|show\s+(?:tables|databases|columns|grants|variables|schemas)\b\s?(?:from\s|like\s|;|--|\#|$)"
                r"|attach\s+database\s|backup\s+(?:database|log)\s\S{1,60}\sto\s|reconfigure\b\s?(?:with\b|;|--|$)|waitfor\s+(?:delay|time)\b)"),
     Severity.HIGH,
     "Stacked statement that runs a procedure, reads files or changes the server."),
    # Many copies of a table multiplied with each other, or a string of millions of characters.
    ("heavy_query",
     re.compile(r"[*)\d]\s?from\s(?P<table>[\w.]{3,60})(?:\sas)?\s\w{1,20}\s?,\s?(?P=table)(?:\sas)?\s\w"
                r"|\b(?:repeat|rpad|lpad|replicate)\s?\([^()]{0,60}(?:\([^()]{0,60}\)[^()]{0,60})?,\s?\d{6,}\s?[)*/+]"
                r"|\bcount\s?\(\s?[*\d]\s?\)\s?from(?:\s[\w.]{1,60}(?:\sas)?\s\w{1,20}\s?,){2}|\bconnect\s+by\s+(?:level|rownum)\s?<=?\s?\d{4,}|\bregexp_substring\s?\(\s?(?:repeat|right|left)\s?\("),
     Severity.HIGH, "Query made slow on purpose, to answer by the time it takes."),
    ("blind_condition",
     re.compile(r"(?<![a-z0-9_])" + _JOIN + r"(?P<same>@@?\w{1,40}|\w{2,40}\s?\([^()]{0,40}\)|0x[0-9a-f]{1,20})[\s)]*(?:=|r?like\b|is\b)[\s(]*(?P=same)"
                r"|" + _BREAK + _JOIN + r"(?P<name>[\w.]{1,40})\s?(?:=|<>|!=)\s?(?P=name)\b"),
     Severity.HIGH, "Condition that compares something with itself."),
    ("blind_condition",
     re.compile(_BREAK + _JOIN + r"(?:" + _OPERAND + r"\s?(?:(?:[<>!=]?=|<>|[<>]|!?~\*?)\s?(?:['\"@(%]|\d{1,12}[\s)]*(?:;|" + _COMMENT + r"|(?:and|or)\b)|(?:any|all|some)\s?\(|\w{1,40}\s?(?:\(|;|" + _COMMENT + r"))"
                r"|\bis\s(?:not\s)?(?:null|true|false|unknown)\b|\b(?:not)?null\b\s?(?:;|" + _COMMENT + r")"
                r"|\b(?:not\s)?(?:[ir]?like|regexp|glob|similar\sto|sounds\slike|in)\s?(?:['\"%@]|\(\s?['\"\d(]|\w{1,40}\s?(?:\(|;|" + _COMMENT + r"))"
                r"|\b(?:not\s)?between\s['\"\w(]{1,20}\s?and\s['\"\w(])"
                r"|(?:(?:true|false|null|\d{1,12}|\w{1,40}\([^()]{0,60}\))[\s)]*(?:;|" + _CUT_OFF + r")|['\"][\w%]{0,20}['\"]?$))"),
     Severity.MEDIUM, "Condition added after a quote that closes the string."),
    # A value that begins with OR, or continues a number with it, and ends in a comment.
    ("blind_condition",
     re.compile(r"(?:^|=)[\s)]*\d{0,12}[\s)]*(?:(?:x?or|and)\s|\|\||&&)[\s(]*(?:not[\s(]+)?" + _OPERAND + r"\s?(?:[<>!=]?=|<>|[<>]|\b(?:r?like|is|in)\b)\s?" + _OPERAND + r"[\s)]*" + _CUT_OFF +
                r"|(?:^|=)\s?-?\d{1,12}[\s'\"`)]{1,5}(?:as\s\w{1,20}\s)?where\s\d{1,12}\s?[<>=]{1,2}\s?\d"
                r"|(?:^|=)\s?-?\d{1,12}[\s)]{1,5}or\s(?:true|not false)" + _END),
     Severity.MEDIUM, "Condition that continues a value of the query, ended by a comment or without any column."),
    # 7 and length(database())>4
    ("blind_condition",
     re.compile(r"(?<![a-z0-9_])(?:x?or|and|\|\||&&)[\s(]+(?:not[\s(]+)?(?:\w{1,30}\s?\(\s?){0,3}(?:(?:database|schema|version|user|current_user|session_user"
                r"|system_user|db_name|sqlite_version|connection_id|pg_backend_pid|current_database|current_schema)\s?\(\s?\)|@@\w{2,40}|is_(?:srvrole)?member\s?\()"
                r"[^=<>&]{0,30}?(?:[<>=]|\b(?:r?like|regexp|between)\s|\bin\s?\(|\bis\s(?:not\s)?null\b)"),
     Severity.MEDIUM, "Condition on the name, user or version of the database."),
    ("blind_condition",
     re.compile(r"\bcase\s+when[\s(]+(?:\d{1,10}\s?(?:=|<>|[<>])\s?\d|'[^']{0,20}'\s?=\s?')|(?<![.\w])(?:i?if|elt|nullif|decode)\s?\(\s?\(?\d{1,10}\s?(?:=(?!=)|[<>])\s?\d{1,10}\)?\s?,"),
     Severity.MEDIUM, "Choice between two values by a condition that is always the same."),
    # '-' or '=' on its own, x'=0-- and x'-1#
    ("quote_operator",
     re.compile(r"^\w{0,20}'\s?\|\|\s?'[^']{0,40}'\s?\|\|\s?'$|^\w{0,20}'\s?(?:[-+^=&*%|<>]{1,2}|r?like|div|mod|or|and)\s?'$|^\w{1,20}\"\s?(?:[-^=&*|<>]{1,2}|r?like|div|mod|or|and)\s?\"$"
                r"|" + _BREAK + r"(?:(?:[-+^*/%=<>|&]{1,2}|(?:div|mod|r?like|is|collate|sounds\slike)\s|\s)\s?(?:not\s)?[\w.\"`]{1,40}(?:\([^()]{0,40}\))?[\s)]*" + _CUT_OFF +
                r"|[-+.,|&^*/;\s]{1,3}sleep\(|;\s?select\b)|^[^\s'\"=]{1,100}['\"]\s?;$|(?:^|=)-\d{1,12}['\"]$"),
     Severity.MEDIUM, "Quote followed by an operator, which turns the text into a calculation."),
    # 12' may be a length, 1' in a field for numbers is the first thing that every scanner sends.
    ("quote_operator", re.compile(r"^\d{1,12}'$"), Severity.LOW, "Number followed by a single quote."),
    ("order_by_probe", re.compile(r"(?:^|=)\s?(?:order|group)\s+by\s+\d{1,5}\s?" + _CUT_OFF), Severity.MEDIUM,
     "ORDER BY / GROUP BY probe used to count columns."),
    ("schema_enumeration",
     re.compile(r"\b(?:from|join)[\s(]+(?:pg_(?:shadow|user|database|tables|roles|authid|class|proc)|sqlite_schema|msysobjects|dba_(?:users|tables)|v\$\w{3,20}"
                r"|sys\.(?:tables|databases|objects|schemas|columns|sql_logins|user\$)|syscat\.\w|syscolumns|sysusers|syslogins|mysql\.(?:user|db|proc|innodb_)|performance_schema\.)"),
     Severity.MEDIUM,
     "Reference to a database system catalogue."),
    ("sql_functions",
     re.compile(r"\bchar\s?\(\s?(?:0x)?[0-9a-f]{1,4}\s?\)\s?n?char\s?\(|\bunhex\s?\(\s?['\"][0-9a-f]{4}|\bcast\s?\([\s(]*(?:select|md5|sha1|version|user|database|concat|cha?r|current_\w{1,20})\s?[('\"][^\r\n]{0,120}?\)\s?as\s(?:int|numeric|signed|bigint)"
                r"|(?:^|[=;'\"(,])\s?select\s(?:md5|sha1|concat(?:_ws)?|cha?r|hex|unhex|group_concat|if|elt)\s?\(\s?['\"\d(@]"
                r"|\b(?:fn_xe_file_target_read_file|fn_trace_gettable|fn_get_audit_file|sys_context|xmltype)\s?\(\s?(?:['\"]|\()|\bopenrowset\s?\(\s?bulk\b"
                r"|\bdeclare\s?@\w{1,30}\s?(?:as\s)?n?(?:var)?char\s?\(|\bbackup\s(?:database|log)\s\S{1,60}\sto\sdisks?\s?="
                r"|(?:^|=)\s?exec(?:ute)?\s(?:sp_|xp_|master\.)|\bexecute\simmediate\s?['\"]|(?:^|=)\d{1,9}\.e\(\w"),
     Severity.MEDIUM,
     "SQL expression used to fingerprint or read a database."),
    ("sql_comment_terminator",
     re.compile(r"(?:--\s|#)$|(?:--\s)"), Severity.LOW,
     "SQL comment terminator used to cut off the rest of a query."),
]

_MONGO_SHELL = r"\s?db\.\w{1,40}\.\w{1,40}\s?\("

_NOSQL = [
    ("operator_injection",
     _Unless(_MONGO_SHELL, r"\[\s*\$(?:ne|eq|gte?|lte?|n?in|regex|where|exists|x?or|nor|and|not|expr|type|mod|elemmatch)\s*\]"
                r"|(?:^|[{,\[=(\s])\s?['\"]?\$(?:ne|gte?|lte?|regex|where)['\"]?\s*:"),
     Severity.HIGH, "MongoDB query operator in user input (authentication bypass)."),
    ("operator_injection",
     _Unless(_MONGO_SHELL, r"(?:^|[{,\[=(\s])\s?['\"]?\$(?:n?in|eq|exists|or|nor|and|not|expr|function|accumulator)['\"]?\s*:"),
     Severity.MEDIUM, "MongoDB query operator in user input."),
    ("js_injection",
     re.compile(r"^[^'\"]{0,300}['\"]\s*\)?\s*(?:;\s*return\b|(?:\|\||&&)\s*(?:" + _QUOTED + r"|[\d.]+|this\.\w{1,40})\s*={2,3})"),
     Severity.HIGH, "JavaScript expression breaking out of a $where clause."),
    ("query_operator",
     re.compile(r"(?:['\"]|\{\s?)\$(?:elemmatch|func|jsonschema|lookup|graphlookup|unionwith|size|all)['\"]?\s*:|['\"]\$text['\"]\s?:\s?\{"
                r"|\[\s*\$(?:func|size|all|text|comment|options|jsonschema)\s*\]"),
     Severity.MEDIUM, "MongoDB query operator in user input."),
    ("server_script",
     re.compile(r"\bdo\s?\{[^{}]{0,120}\bnew date\b[^{}]{0,40}\}\s?while\b"
                r"|^[^'\"]{0,300}['\"][\s)}]*(?:;|\|\||&&)\s?(?:(?:sleep|while|for)\s?\(|this\.\w{1,40}(?:\.\w{1,40}){0,2}\s?(?:\(|\.match|\[))"
                r"|\bdb\.\w{1,40}\.\w{1,40}\s?\([^\r\n]{0,200}?\)\s?;\s?return\b"),
     Severity.HIGH, "JavaScript run by the database, often to delay the answer."),
]

_LDAP = [
    ("filter_injection",
     re.compile(r"\*\w{0,40}\s?\)\s?\(\s?(?:[|&!]|[\w.-]{1,40}\s?[~<>]?=)|\)\s?\(\s?(?:[|&!]\s?\(|&\s?\)|\|\s?\(|[\w.-]{1,40}=\*)"
                r"|\(\s?[|&]\s?\([\w.-]{1,40}[~<>]?=(?!=)|\)\s?\(\s?\(?\s?[|&]\s?[\w.-]{1,40}="),
     Severity.HIGH, "LDAP filter syntax closing one clause and opening another."),
    ("filter_injection",
     re.compile(r"=\w{1,60}\)\s?[&|]\s?\((?:cn|uid|ou|dc|sn|mail|objectclass|samaccountname|userpassword)[~<>]?="),
     Severity.MEDIUM, "LDAP attribute filter appended to a value."),
    ("filter_injection", re.compile(r"\)!\([\w.-]{1,40}[~<>]?="), Severity.HIGH,
     "LDAP filter syntax closing one clause and opening another."),
]

_XPATH = [
    ("expression_injection",
     re.compile(r"^[^'\"]{0,300}['\"][\s)\]]*(?:or|and|\|)[\s(]*(?:not\s?\(\s?)?(?:count|name|local-name|string-length|substring|contains|starts-with|doc|doc-available|unparsed-text|position|last|string)"
                r"\s?\(\s?(?:/|\.\.?/|\*|@|name\s?\(|local-name\s?\(|\)|['\"]https?:|concat\s?\()"
                r"|['\"]\s?\]\s?\|\s?/{1,2}[\w*@]|\]\|//?[\w*@]|\bdoc(?:-available)?\s?\(\s?(?:concat\s?\(\s?)?['\"](?:https?|file):"
                r"|\b(?:string-length|substring|count)\s?\(\s?(?:name\s?\(\s?)?/{1,2}[\w*]"),
     Severity.HIGH, "XPath expression that reads other parts of the document."),
    ("expression_injection",
     re.compile(r"\b(?:child|ancestor|descendant|following|preceding|parent|self)(?:-or-self|-sibling)?::(?:node|text|comment)\s?\(\s?\)"
                r"|\b(?:child|ancestor|descendant|following|preceding|parent)(?:-or-self|-sibling)?::\*|/\*\[\d{1,6}\]/|\]/(?:parent|child|ancestor)::"),
     Severity.MEDIUM, "XPath axis in a value."),
]

# Events that fire without a tag in the value; inside a tag any on...= counts.
_EVENTS = (r"on(?:error|load\w{0,8}|unload|(?:dbl|aux)?click|mouse\w{2,6}|pointer\w{2,18}|focus(?:in|out)?|blur|key\w{2,5}"
           r"|input|change|submit|toggle|begin|start|finish|animation\w{3,9}|transition\w{3,6}|drag\w{0,5}|drop|wheel|scroll|show"
           r"|copy|cut|paste|before\w{3,12}|touch\w{3,6}|resize|hashchange|message|pageshow|play\w{0,4}|canplay)")

# A page that loads a script lying next to it: <script src="./app.js" defer></script>
_OWN_SCRIPT = (r"(?!\s*script\s(?:(?:type=\"module\"|async|defer)\s)?src=\"(?:\./)?(?:(?:js|src|assets)/)?[\w-]{1,40}(?:\.min)?\.m?js\""
               r"(?:\s(?:type=\"module\"|async|defer)){0,2}\s?>\s?</script>)")

_XSS = [
    ("script_tag",
     re.compile(r"<" + _OWN_SCRIPT + r"\s*script(?:\s*/|\s+[\w:-]{1,40}\s*=|[\s>]*\s*[^\s<`]{0,60}(?:[(=;{\[+]|(?!(?<=`<script>)`(?:[\s.,;:!?)]|$)(?![^\r]{0,300}</\s?script))`))|['\">]\s*<" + _OWN_SCRIPT + r"\s*script[\s>]"),
     Severity.HIGH, "Inline <script> tag."),
    ("script_tag",
     re.compile(r"<\s?script\b[^<>]{1,120}>\s?(?:alert|confirm|prompt|eval)\s?[(`]|<\s?script\b[^<>]{0,120}>[^<]{0,80}?\b(?:onerror|throw)\b|<\s?scr(?:\u0131|i\u0307)pt[\s>/]"),
     Severity.HIGH, "Inline <script> tag."),
    # Names that a filter leaves behind when it removes "script" or a tag once: scrscriptipt.
    ("script_tag",
     _Containing("scr|java|<", r"<\s?/?\s?scr(?:script|<[^<>]{0,12}>)ipt\b|\bjava(?:scr(?:script|<[^<>]{0,12}>)ipt|<[^<>]{0,12}>script)\s?:|<\s?script\b[^<>]{0,120}>[^<a-z]{0,80}(?:(?:alert|confirm|prompt|eval)\s?[(.=`\[]|document\.(?:cookie|write|location)\b)"),
     Severity.HIGH, "Inline <script> tag."),
    ("script_tag", re.compile(r"<\s*script[\s>]"), Severity.LOW,
     "Mention of a <script> tag."),
    ("event_handler",
     re.compile(r"<[a-z!?/][^<>]*[\s/\"'\x00-\x1f]on[a-z]{3,40}\s*=(?!\s?\{[\w.]{1,60}\})"
                r"|['\"][\s/]*(?:[a-z-]{1,30}(?:\s?=\s?[^\s\"'<>]{0,40})?\s){0,3}" + _EVENTS + r"\s*=\s*[\"'\w]"
                r"|(?<![.\w$])" + _EVENTS + r"=[\"']?(?!(?:async\s+)?function\b)[\w.\[\]]{1,60}\s?[(`=]"),
     Severity.HIGH, "HTML event-handler attribute carrying script."),
    ("script_tag", re.compile(r"<\s?[a-z][\w-]{0,20}:script\b|[+ ]adw-\s?/?\s?(?:script|img|svg|iframe)\b"), Severity.HIGH,
     "Script tag behind an XML namespace or UTF-7."),
    ("js_uri",
     re.compile(r"(?:=|\burl\()\s*[\"']?\s*(?:j\s?a\s?v\s?a|v\s?b)\s?s\s?c\s?r\s?i\s?p\s?t\s?:(?!\s*(?:void\s*\(|;|[\"']))"
                r"|\bdata\s*:\s*(?:text/html|image/svg\+?\s?xml|application/xhtml)[^,<>]{0,60},"),
     Severity.HIGH, "Script URI used as an attribute or parameter value."),
    ("js_uri",
     re.compile(r"(?:j\s?a\s?v\s?a|v\s?b)\s?s\s?c\s?r\s?i\s?p\s?t\s?:(?!\s*void\s*\(|\s?`(?:``|[\s.,;)]))\s*[^\s\"'<>]{0,80}[(`=/\[]"),
     Severity.MEDIUM, "javascript: URI scheme."),
    ("svg_vector", _Seq(r"<\s*svg[\s>/]", r"<[^<>]*\bon\w{3,30}\s*=|^[^<>]*\bon\w{3,30}\s*="), Severity.HIGH,
     "SVG-based XSS vector."),
    ("img_onerror", re.compile(r"<\s*img[^<>]+onerror\s*="), Severity.HIGH,
     "Classic <img onerror=> XSS."),
    ("html_injection",
     re.compile(r"<\s*iframe[^<>]+srcdoc\s*=|\bstyle\s*=[^<>]{0,200}(?:\bexpression\s*\(|-moz-binding|\bbehaviou?r\s*:)"
                r"|<\s*(?:object|embed|applet)[^<>]+\bdata\s*:\s*text/"),
     Severity.HIGH, "Markup that runs script without a <script> tag."),
    ("html_injection",
     re.compile(r"<\s?meta\b[^<>]{0,120}\bhttp-equiv\s?=\s?[\"']?\s?(?:refresh|set-cookie)\b|<\s?base\s[^<>]{0,80}\bhref\s?="
                r"|<\s?style\b[^<>]{0,80}>[^<]{0,200}(?:@import|\bexpression\s?\(|-moz-binding|\bbehaviou?r\s?:)"),
     Severity.MEDIUM, "Markup that redirects the page or loads foreign styles."),
    ("indirect_call",
     re.compile(r"\.\s?(?:call|apply)\s?`\s?\$\{|!!?\[\][\[\]()!+]{20}"
                r"|\b(?:window|self|top|parent|globalthis|frames)\s?\[\s?[\"'`](?:alert|confirm|prompt|eval|fetch|\w{1,20}[\"'`]\s?\+)"),
     Severity.HIGH, "Function reached by an indirect spelling to dodge a filter."),
    ("indirect_call",
     re.compile(r"\bset(?:timeout|interval)\s?\(\s?(?:[\"'`]|name\b|location\b)|^(?:document|window)\.(?:cookie|location|domain)\s?="),
     Severity.MEDIUM, "Script text run by a timer, or a write to a sensitive property."),
    # Only where the first quote in the value is the one being closed.
    ("js_breakout",
     re.compile(r"^[^'\"]{0,300}['\"][\s)\]};]{0,8}[-+*/,;|&^%?:]{1,4}\s*(?:(?:window|self|top)[.\[]['\"]?)?"
                r"(?:alert|confirm|prompt|eval|fetch|import|print)\s?[(`]"
                r"|\beval\s*\(\s*(?:atob|unescape|string\.fromcharcode|location)\b"),
     Severity.HIGH, "Value closes a script string and calls a function."),
    # The usual proof of a script injection, also where the tag around it was mangled or is not needed.
    ("dom_proof",
     re.compile(r"\b(?:alert|confirm|prompt)\s?[(`]\s?[`'\"]?document\.(?:cookie|domain)\b"),
     Severity.MEDIUM, "Call that shows the page's cookie or domain."),
    # The first quote ends an attribute, and the tag around the value with it.
    ("markup_breakout",
     re.compile(r"^[^'\"]{0,300}['\"][\s/]{0,3}>[^<>]{0,40}<\s?/?[a-z!][\w:-]{0,30}[\s/>]|^\s?</(?:title|textarea|style|script|noscript|template|xmp|noembed|noframes)\s?>\s?<\s?[a-z]"),
     Severity.MEDIUM, "Value that closes an attribute and its tag to add markup."),
    ("js_breakout",
     re.compile(r"^(?:[^'\"]{0,300}['\"]|[^`]{0,300}`)[\s)\]};]{0,8}[-+*/,;|&^%?:\s})]\s?(?:(?:window|self|top)[.\[]['\"]?)?(?:alert|confirm|prompt)\s?[(`][^\r\n]{0,120}[)`]\s?[-+*/,;|&^%?:}\s]{0,4}(?:['\"`({\[]|//|<!--|$)"
                r"|^\s?[)\]};]{1,6}\s?(?:alert|confirm|prompt|eval|fetch|import)\s?[(`][^\r\n]{0,120}[)`]\s?[;}]{0,3}\s?(?://|<!--|[({\[]\s?['\"]?$)"
                r"|(?:^|=)\s?`?\$\{\s?(?:alert|confirm|prompt|eval|fetch|import)\s?[(`]"),
     Severity.HIGH, "Value closes a script string and calls a function."),
    ("indirect_call",
     re.compile(r"\b(?P<v>[a-z_]\w{0,9})\s?=\s?(?:alert|confirm|prompt|eval)\s?[;,][^\r\n]{0,100}?\b(?P=v)\s?\("
                r"|\[\s?['\"][^'\"\]\\]{0,12}\\[0-7]{2,3}[^'\"\]]{0,60}['\"]\s?\]"
                r"|\b(?:window|self|top|parent|globalthis|frames|this|document)\s?\[\s?['\"]\w{1,12}['\"]\s?\+?\s?['\"]\w{1,12}['\"]\s?\]"
                r"|\[\]\s?\[\s?['\"`]\w{1,20}['\"`]\s?\]\s?[\[.(]|\[\s?['\"`]constructor['\"`]\s?\]\s?[(\[]"
                r"|\[\s?\d?\s?\]\.(?:find|findindex|map|some|every|filter|foreach|reduce|sort)\s?\(\s?(?:alert|confirm|prompt|eval)\s?\)"
                r"|(?<![`\w.])(?:function|settimeout|setinterval)`[^`\s][^`]{0,200}``?(?:$|[;,)`'\"])|\breflect\.(?:apply|construct)\s?\(\s?(?:alert|confirm|prompt|eval|function)\b"),
     Severity.HIGH, "Function reached by an indirect spelling to dodge a filter."),
    ("data_theft",
     re.compile(r"\b(?:fetch|sendbeacon|open|get|post|ajax)\s?\([^;<>\r\n]{0,200}\b(?:document\.cookie|localstorage\b|sessionstorage\b)"
                r"|(?:\.src|\blocation(?:\.href)?|\.action)\s?=\s?['\"`][^;<>\r\n]{0,200}\bdocument\.cookie"
                r"|\binnerhtml\s?=\s?(?:location\.(?:hash|search|href)|document\.(?:url|referrer|location))\b"
                r"|(?:^|[;=])\s?location(?:\.href)?\s?=\s?(?:name\s?(?:$|[;&)])|location\.(?:hash|search)|['\"`]\s?javascript:)"),
     Severity.HIGH, "Script that sends the cookie away or runs text from the address."),
    ("html_injection",
     re.compile(r"\bdatasrc\s?=\s?['\"]?\#|<\s?\?import\b|\btext/x-scriptlet\b|\blivescript:|<\s?html\s[^<>]{0,60}xmlns:xss\b|<\s?(?:\w{1,8}:)?vmlframe\b"
                r"|<\s?(?:bgsound|i?layer|applet)\s[^<>]{0,80}(?:src|code|archive)\s?=|<\s?link\b[^<>]{0,120}\bhref\s?=\s?['\"]?(?:https?:)?//"
                r"|<[^<>]{1,200}\sformaction\s?=|\bimport\s?\(?\s?['\"`](?:https?:)?//|\$\.getscript\s?\(|\[(?:color|size|font|img|url)\b[^\]]{0,80}\b(?:expression\s?\(|javascript:)"),
     Severity.MEDIUM, "Markup or script that loads something from another site."),
    ("svg_vector",
     _Containing("attributename", r"<\s?(?:\w{1,8}:)?(?:animate\w{0,10}|set)\b[^<>]{0,200}\battributename\s?=\s?[\"']?\s?(?:on[a-z]{3,40}|(?:xlink:)?href)\b"), Severity.HIGH,
     "SVG animation that sets an event handler or an address."),
    ("indirect_call", _JoinedText(r"javascript:|\b(?:alert|eval|constructor|fromcharcode|document|location|settimeout|setinterval|innerhtml)\b"), Severity.HIGH,
     "Function reached by an indirect spelling to dodge a filter."),
    ("indirect_call", _Containing("![]", r"!\[\][\[\]()!+ ]{15}"), Severity.HIGH, "Function reached by an indirect spelling to dodge a filter."),
    ("dom_proof", _Containing("alert|confirm|prompt", r"\b(?:alert|confirm|prompt)\s?[(`]\s?/\s?[\w ]{1,30}\s?/\s?(?:\.source\s?)?[)`]"), Severity.MEDIUM,
     "Call that proves a script injection."),
    ("js_breakout",
     _Containing("document|location", r"^[^'\"]{0,300}['\"][\s)\]};]{0,8}[-+*/,;|&^%?:]{1,4}\s?(?:(?:window|self|top)\.)?(?:document\.(?:write(?:ln)?\s?[(`]|\w{1,20}\s?=(?!=))|location(?:\.\w{1,10})?\s?=(?!=))"),
     Severity.HIGH, "Value closes a script string and changes the page."),
    ("html_injection",
     _Containing("expression|import|ev:|mhtml:", r"\bexpression\s?\(\s?(?:alert|confirm|prompt|eval|document|window|javascript)\b|<\s?link\b[^<>]{0,80}\brel\s?=\s?[\"']?import\b"
                 r"|\bev:(?:event|handler)\s?=|<[^<>]{1,80}\ssrc\s?=\s?[\"']?mhtml:"),
     Severity.MEDIUM, "Markup that runs or loads a script in an old or unusual way."),
    ("event_handler", _Containing("on", r"<[a-z][^<>]{0,100}\son(?:load|error|click|focus|mouseover)[^a-z<>\"'=]{2,60}="), Severity.HIGH, "HTML event-handler attribute carrying script."),
]

_CMD_PATH = r"(?:/(?:usr/)?(?:local/)?s?bin/)"
# Unmistakable commands, and ones that are also ordinary words (cat, id, find).
_CMD_STRONG = (r"(?:whoami|wget|curl|ifconfig|ipconfig|uname|netstat|nslookup|powershell(?!\s\d)|pwsh|bash|systeminfo|tasklist"
               r"|ncat|chmod|busybox|phpinfo|cmd\.exe)\b(?!\s*=|-|\s\|\s)")
_CMD_WORD = r"(?:ls|cat|id|nc|sh|ps|dir|pwd|rm|ping|sleep|type|head|tail|echo|perl|python[23]?|php|ruby|net|cmd|zsh|touch|traceroute|dig|env|set|ver)"
# "; echo $name;" is PHP, and so is echo $row['id'].
_PHP_VARIABLE = r"[a-z_]\w{0,40}\s?(?:;(?:\s|$)|->|\[|\.\s)"
_CMD_ARGS = (r"(?:\s+(?:[-/\\~*%<>'\"]|\$(?!" + _PHP_VARIABLE + r")|c:|\.{1,2}/)|\s*[<>;&|]\s*[-/\\$~*%&|]|\s*[<>]|\s*\$\{?ifs\b"
             r"|\s*;?" + _END + r")(?!=)")
_CMD_PHRASE = (r"(?:sleep\s+\d|ping\s+(?:\d|[\w-]{1,60}\.\w)|net\s+(?:user|view|localgroup|share|start|use)\b"
             r"|echo\s[^;|&<>\n]{1,80}>|echo\s?(?:\$(?!" + _PHP_VARIABLE + r")|[\w'\"]{1,40}\$\()|cat\s+[\w./-]{1,80}\.(?:php|conf|ini|env|txt|sh|py|log)\b)")
_CMD = r"(?:" + _CMD_PATH + r"\w|" + _CMD_STRONG + r"|" + _CMD_PHRASE + r"|" + _CMD_WORD + _CMD_ARGS + r")"

# What a command follows: a separator, or the start of the value where it is the whole value.
# Not a bracket or backtick by itself: a manual writes (git -C dir) and `python -c "..."`.
_CHAIN = r"(?:[;|&]|\$\(|=\s?`)\s*"
_ALONE = r"(?:^|[=;|&]|\$\(|=\s?`)\s*"
_WRAPPER = (r"(?:sudo|doas|nohup|setsid|strace|ltrace|xargs|env|timeout\s\d{1,6}[smhd]?|stdbuf\s-\w{1,4}"
            r"|(?:ba|da|z|k)?sh\s-\w{0,4}c)")
_WEAK_WRAPPER = r"(?:command|builtin|exec|eval|time|nice)"       # also ordinary words
_OPTIONS = r"(?:\s-[\w-]{1,20}(?:\s\d{1,6}|\sroot)?){0,3}"
# Programs that say little on their own, but not after a separator and with an option or a path.
_TOOL = (r"(?:tac|nl|less|more|od|xxd|strings|rev|sort|uniq|cut|paste|tr|fold|comm|diff|g?awk|sed|[ef]?grep|find|locate|cp|mv|ln|dd|tee|tar|g?zip|unzip"
         r"|gunzip|base(?:32|64)|openssl|vim?|nano|gdb|gcc|git|docker|kubectl|crontab|useradd|adduser|usermod|passwd|chown|chattr|mount"
         r"|kill(?:all)?|pkill|reboot|systemctl|service|journalctl|df|du|free|lsof|ss|ip|route|mysql(?:dump)?|psql|ssh|scp|sftp|rsync|telnet"
         r"|socat|tcpdump|nmap|node|lua|java|apt(?:-get)?|yum|apk|pip3?|npm|printf|stat|mkdir)")
_TOOL_ARG = r"\s+(?:--?[a-z][\w-]{0,30}(?:$|[\s=;|&)`'\"/.\d])|/(?:$|[\s;|&*?]|(?:etc|home|tmp|var|usr|opt|root|proc|dev|s?bin|srv|mnt|media|boot|lib|sys|app|www|data)\b)|~/|\.{1,2}/|\$[\w({]|'?\$?\{?\bbegin\s?\{)"
_REPORTER = r"(?:printenv|lscpu|lsblk|dmesg|lsof|lsb_release|sestatus|getent|hostnamectl|pstree|mkfifo)"
_INTERPRETER = (r"(?:(?:python[23]?(?:\.\d{1,2})?|pypy3?)\s(?:-\w\s)?-c|(?:perl|ruby|lua|node(?:js)?)\s(?:-\w{1,8}\s)?-\w{0,3}e|php\s(?:-\w\s)?-r"
                r"|(?:ba|da|z|k)?sh\s-\w{0,4}c|busybox\s\w{2,10})")

_SPLIT_NAMES = ("whoami", "wget", "curl", "ifconfig", "ipconfig", "uname", "netstat", "nslookup", "powershell", "pwsh", "bash",
                "cat", "passwd", "chmod", "python", "python3", "perl", "nc", "ncat", "ping", "sudo", "sleep")

# PHP functions that run code, read files or open connections.
_PHP_CALL = (r"(?:system|(?:shell_)?exec|passthru|popen|p?fsockopen|proc_open|pcntl_exec|eval|assert|create_function|call_user_func(?:_array)?"
             r"|base64_decode|gz(?:inflate|uncompress)|str_rot13|file_(?:get|put)_contents|readfile|show_source|highlight_file|curl_(?:init|exec)"
             r"|unserialize|move_uploaded_file|ini_set|putenv)")
# Programs of administrators and developers, which run others when given a name.
_ADMIN_TOOL = (r"(?:apt(?:-get|itude)?|dnf|yum|pacman|pip3?|docker|kubectl|helm|ansible(?:-\w{1,20})?|terraform|tcpdump|nmap|masscan|crontab"
               r"|user(?:add|mod|del)|iptables|ssh|scp|rsync|tmux|vim?|nano|gdb|strace|cpulimit|bridge)")

# What may stand before a separator where the value is a host, a number or a name, not a sentence.
_WORD_BEFORE = r"(?:^|=)[\w.:-]{0,60}"
_ADDRESS = r"(?:(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}|\blocalhost)"
# Commands too short or too common to mean anything outside the places below.
_CMD_SHORT = r"(?:id|ls|dir|ps|pwd|who|w|ver|env|set|date|hostname|uptime|last|history|users|groups|df|du|sort|reboot|halt|poweroff|printenv|uname|whoami|ifconfig|ipconfig)"
_PHP_PROOF = r"(?:" + _PHP_CALL + r"|phpinfo|print(?:_r)?|var_dump|md5|sleep|die|exit)"
_SCRIPT = r"[\w./\\-]{1,60}\.(?:py|pl|php|rb|sh|js|vbs|ps1|bat|elf)\b"
_FOLDER = r"/(?:etc|home|tmp|var|usr|opt|root|proc|dev|s?bin|srv|mnt|boot|lib|sys|app|www)/"

# "```sh" and "#!/bin/sh" are the first line of a program that is shown, not a value cut off by a line break.
_ONE_WORD = r"^(?!```|#!/)\S{0,300}[ ]?[\r\n]\s*"

# A program that begins with a definition, and neither reads the request nor runs commands.
_PROGRAM = (r"(?!(?:function|class|namespace|use|\$\w{1,40}\s?=|//|/\*|\#|for|foreach|if)(?![^\r]{0,600}?(?:\$_(?:get|post|request|cookie|server|files)"
            r"|\b(?:system|(?:shell_)?exec|passthru|popen|proc_open|pcntl_exec|eval|assert|create_function|call_user_func\w{0,6}|base64_decode|str_rot13|include|require|file_put_contents|phpinfo)\b)))")

_CMDI = [
    ("shell_metachars",
     # "run: | curl" is a block of YAML, "f($x); echo 'y'" is PHP.
     re.compile(r"(?:;(?!(?<=\);)\s?echo\s)|(?<!: )\||&&|&\s|(?:^|=)&|=`)\s*(?!(?:head|tail)\s-(?:n\s?)?\d{1,4}\s?(?:$|\|))" + _CMD + r"|&\s*" + _CMD_STRONG + r"|=\s?`" + _CMD_WORD + r"\b[^`]{0,200}`|(?<![\w\s])[|;]\s?id\s?[|;]"
                r"|[;|&]\s*\{\s*" + _CMD_WORD + r"\s*,"),
     Severity.CRITICAL, "Shell metacharacter chaining into a command."),
    ("newline_command",
     re.compile(_ONE_WORD + _CMD), Severity.HIGH,
     "Line break followed by a shell command."),
    ("command_substitution",
     re.compile(r"\$\(\(\s*\d+\s*[ *+-]\s*\d+\s*\)\)|\$\(\s*echo\b|[(.]`echo\s[^`]{0,200}`[).]"
                r"|\$\(\s*(?:" + _CMD_PATH + r"|" + _CMD_STRONG + r"|" + _CMD_WORD + r"(?:\)|" + _CMD_ARGS + r")|" + _CMD_PHRASE + r")"
                r"|(?:^|[=;|&'\"@])\s?`\s*(?:" + _CMD_PATH + r"|" + _CMD_STRONG + r"|" + _CMD_WORD + r"(?=[\s`;|&/<>$]))[^`]{0,200}`(?:[;&'\"|]|" + _END + r")"),
     Severity.HIGH, "Command substitution $(...) / backticks."),
    ("shell_expansion",
     re.compile(r"\$\{?ifs\b|\(\)\s*\{\s*:\s*;?\s*\}\s*;"), Severity.HIGH,
     "Shell expansion trick (${IFS}, Shellshock function)."),
    ("split_command",
     _SplitCommand(*_SPLIT_NAMES),
     Severity.HIGH, "Command name broken up with quotes or backslashes."),
    ("shell_glob",
     re.compile(r"(?:^|[\s=;|&(])/[\w?]{0,8}\?\?[\w?]{0,8}/[\w?]{0,12}\?[\w?]{0,12}(?:$|[\s;|&])"
                r"|\b(?:cat|head|tail|less|more|nl|tac|xxd)\s+/[\w./-]{0,40}[?*\[]"),
     Severity.HIGH, "Wildcards standing in for a command or file name."),
    ("shell_construct",
     re.compile(r"<\(\s?(?:cat|curl|wget|echo|ls)\b|\b(?:ba|z|da)?sh\s?<<<|(?:^|=)\{(?:cat|ls|curl|wget|nc|ping|echo),[^{}\s]{1,80}\}"
                r"|(?<![\w:])(?P<fn>[\w:]{1,20})\s?\(\)\s?\{\s?(?P=fn)\s?\|\s?(?P=fn)\s?&"),
     Severity.HIGH, "Shell construct that runs a command (process substitution, here-string, fork bomb)."),
    ("windows_command",
     re.compile(r"\bfor\s(?:/[dflr]\s(?:\"[^\"]{0,60}\"\s)?)?%{1,2}[a-z]\sin\s?\("
                r"|\bif\s(?:/i\s)?(?:not\s)?(?:exist|defined|errorlevel)\s[^\s]{1,80}\s\(?\s?@?(?:cmd|echo|call|del|start|copy|type)\b"
                r"|\bcertutil(?:\.exe)?\s-(?:urlcache|decode)\b|\bbitsadmin(?:\.exe)?\s/transfer\b|\bregsvr32(?:\.exe)?\s/[siu]\b"
                r"|\bmshta(?:\.exe)?\s(?:https?|javascript|vbscript):|\biex\s?\(|\.downloadstring\s?\("
                r"|\bpowershell(?:\.exe)?\s[^|;&]{0,80}-e(?:nc|ncodedcommand)?\s[a-z0-9+/=]{16}"),
     Severity.HIGH, "Windows batch or download command."),
    ("windows_command",
     re.compile(r"\binvoke-(?:expression|webrequest|restmethod|command)\b\s?(?:-\w|[$('\"{;|&]|https?:|\w{1,20}[:/\\(]|$)|\bnew-object\s(?:system\.)?net\.webclient\b"),
     Severity.MEDIUM, "PowerShell cmdlet that downloads or runs code."),
    ("script_upload",
     re.compile(r"\bfilename\s?=\s?\"[^\"]{0,200}\.(?:php\d?|phtml|phar|jspx?|aspx?|ashx|cgi)(?:[.\s:;%$][^\"]{0,30})?\""),
     Severity.MEDIUM, "Upload of a file the server might run."),
    ("code_execution",
     re.compile(r"(?<![.\w])(?:system|shell_exec|passthru|popen|proc_open|exec)\s*\(\s*['\"$](?!\s*\))"
                r"|\bphpinfo\s*\(\s*\)|<\?php\s" + _PROGRAM + r"|\bos\.(?:system|popen)\s*\(|\bruntime\.getruntime\s*\("),
     Severity.MEDIUM, "Server-side code calling a shell."),
    # From the start of a value, so that text which mentions a function is left alone.
    ("code_execution",
     re.compile(r"(?:^|;|(?<! )=)\s?@?" + _PHP_CALL + r"\s?\(\s?[^\s()][^\r\n]{0,300}?\)\s?;?\s?(?:$|&)"
                r"|\(\s?['\"]?" + _PHP_CALL + r"['\"]?\s?\)\s?\(|['\"]\s?\.\s?['\"]\w{0,20}['\"]\s?\)\s?\("
                r"|<\?(?:=|\s?(?:echo|print|system|eval|include|require)\b)"
                r"|(?:^|=)\s?\$(?:\{[\w@$]{1,40}\}|[\w@$]{1,40})(?:\[[\w@$'\"-]{1,40}\]){0,3}\s?\([^()]{0,80}\)\s?;?\s?(?:$|&)"),
     Severity.MEDIUM, "PHP call or tag as a whole value, or a function name put together from pieces."),
    ("code_execution",
     re.compile(r"\brequire\s?\(\s?['\"`](?:node:)?child_process['\"`]\s?\)\s?\.\s?(?:exec|spawn|fork)|\bprocess\.(?:mainmodule|binding)\b"
                r"|\bconstructor\._load\s?\(|(?:^|=)new function\s?\("),
     Severity.MEDIUM, "Node.js code that loads a module or starts a process."),
    ("split_command", _FilledCommand(*_SPLIT_NAMES), Severity.HIGH, "Command name broken up with empty expansions."),
    ("newline_command",
     _Containing("\n|\r", _ONE_WORD + r"(?:" + _TOOL + _TOOL_ARG + r"|" + _WRAPPER + r"\s+" + _CMD + r"|" + _REPORTER + r"\s*(?:$|[\r\n;|&])|ps\s+(?:aux|ax|-?ef)\b)"),
     Severity.HIGH, "Line break followed by a shell command."),
    ("chained_tool",
     # "ls | sort -n" ends a pipe, and with a file named it is found by another entry.
     re.compile(r"(?!(?<!\|)\|\s?(?:sort|uniq|cut|tr|[ef]?grep|rev|fold|comm)\s-)" + _CHAIN + r"(?:" + _TOOL + _TOOL_ARG + r"|" + _REPORTER + r"(?:\s+-|\s*(?:$|[;|&)`]))|ps\s+(?:aux|ax|-?ef)\b|kill\s+-\d"
                r"|(?:nc|telnet)\s+(?:\d{1,3}(?:\.\d{1,3}){3}|[\w.-]{3,80}\s\d{2,5})\b|(?:systemctl|service)\s(?:start|stop|restart|status|disable)\b|ip\s(?:a|addr|link|route)\b"
                r"|(?:w|who|last|date|hostname|df|users|groups|env|history|jobs)\s?(?:&&|\|\||;\s?(?:\#|cat\b|ls\b|id\b|whoami\b|uname\b)))"),
     Severity.HIGH, "Separator followed by a system tool with an option or a path."),
    ("chained_tool",
     re.compile(r"(?:^|[^\s;|&])\s?(?:;|\|{1,2}|&&)\s?" + _ADMIN_TOOL + r"\s(?:-{1,2}\w|[\w./(-]{1,60}(?:$|[\s;|&]))|^(?:;|\|)\s?" + _ADMIN_TOOL + r"\s[\w./(-]"
                r"|\s-wrapper\s[\w/]{1,20},-c\b"),
     Severity.MEDIUM, "Separator followed by an administration tool."),
    ("wrapped_command",
     _Containing("sudo|doas|nohup|setsid|trace|xargs|env|timeout|stdbuf|sh -|command|builtin|exec|eval|time|nice|=|'|\"", _ALONE + _WEAK_WRAPPER + r"\s+(?:" + _CMD_STRONG + r"|(?:ba|da|z|k)?sh\s-\w{0,4}c)|" + _ALONE + _WRAPPER + _OPTIONS + r"\s+['\"]?(?:" + _WRAPPER + r"\s+['\"]?)?(?:" + _CMD_PATH + r"\w|" + _CMD_STRONG
                + r"|" + _CMD_PHRASE + r"|" + _CMD_WORD + r"(?:\s+[-/]|\s?['\"]?\s?(?:$|[;|&\#)]))|(?:nc|telnet)\s[\w.-]{3,80}\s\d)"
                r"|[;|]\s?(?:\w{1,20}=\S{0,40}\s+" + _CMD_STRONG + r"|'" + _CMD_STRONG + r"'|\"" + _CMD_STRONG + r"\")"),
     Severity.HIGH, "Command run through another program (sudo, env, xargs, sh -c)."),
    ("inline_code", _Containing(r"python|pypy|perl|ruby|lua|node|php|sh -|busybox", _ALONE + _INTERPRETER + r"\s?(?:['\"$]|\S{1,40}[(;])"), Severity.HIGH,
     "Interpreter given its program on the command line."),
    ("pipe_to_shell",
     re.compile(r"\|\s?(?:sudo\s)?" + _CMD_PATH + r"?(?:(?:ba|da|z|k)?sh|iex)\s?(?:-\s?)?(?:$|[;&\#)`'\"])"
                r"|\b(?:curl|wget|echo|cat|printf)\s[^|]{1,200}\|\s?(?:sudo\s)?(?:python[23]?|perl|php|ruby|node)\s?(?:-\s?)?(?:$|[;&\#)])"
                r"|\bbase(?:64|32)\s(?:-d|--decode)\b[^|]{0,80}\|\s?\w"),
     Severity.HIGH, "Output piped into a shell or interpreter."),
    ("variable_command",
     _Containing(r"$|alias", r"(?:^|[=;&|])\s?(?P<var>[a-z_]\w{0,15})=[^\s;&|=]{1,60}\s?(?:;|&&)[^\r\n]{0,200}?(?:;|&&|\|)\s?\$\{?(?P=var)\}?(?:[$\s;&|]|$)"
                r"|(?:^|[=;&|])\s?(?P<one>[a-z_]\w{0,15})=[^\s;&|=]{1,60}\s?(?:;|&&)\s?\$\{?(?P=one)\}?(?:[$\s;&|]|$)"
                r"|\balias\s(?:-\w{1,5}\s)?(?P<alias>[\w.-]{1,20})=[^\s;&|]{1,60}\s?(?:;|&&?|\|\|)\s?(?P=alias)\b"
                r"|(?:^|[\s=;|&(])\$'(?:\\[0-7]{2,3}|[a-z/]){2,40}'(?:$|[\s;|&)])"
                r"|\$\{(?:path|home|pwd|shell|hostname|user|shellopts|bash\w{0,12}|ps[124])(?:\#\#|%%|:\s?-?\d|//)"),
     Severity.HIGH, "Command put together from shell variables."),
    ("command_substitution",
     _Containing(r"$(|${|`", r"\$\(\s?<\s?[/~.\w]|\$\{\s?`\s?(?:" + _CMD_STRONG + r"|" + _CMD_WORD + r")\b[^`]{0,100}`\s?\}"
                r"|\$\(\s?(?:printf|base64|xxd|rev|expr|awk|sed|grep|seq|sort|find|tr|hostname|date)\s[-+'\"\d/$]|\$\(\s?(?:hostname|date|pwd|uptime|printenv)\s?\)"
                r"|`\s?(?:" + _CMD_STRONG + r"|" + _CMD_WORD + r"|hostname)(?=[\s`;|&/<>$])[^`]{0,100}`\.[\w-]{1,60}\.\w"),
     Severity.HIGH, "Command substitution $(...) / backticks."),
    ("command_substitution",
     re.compile(r"[\w.]\$\(\s?(?:id|whoami|uname)\s?[;|&)]|[\w.]`\s?(?:id|whoami|uname|ifconfig)\s?`(?:&|$)"),
     Severity.HIGH, "Command substitution $(...) / backticks."),
    ("shell_glob",
     _Containing(r"*|[|?", r"(?:^|[\s=;|&(<])/(?:(?:usr/)?s?bin|etc|proc|root)/[\w./-]{0,30}(?:\[[^\]\s/]{1,10}\]|\*\w|\w\*(?:$|[\s;|&])|\?\w{0,8}\?\w{0,8}(?:$|[\s;|&]))"
                r"|(?:^|[\s=;|&(<])/(?:\[b\]in|b\[i\]n|bi\[n\]|\[e\]tc|e\[t\]c|et\[c\]|\[u\]sr|u\[s\]r|us\[r\])/|(?:^|[\s=;|&(])/\w{0,4}[?*]\w{0,4}/(?:cat|sh|bash|nc|id|ls|wget|curl|whoami|passwd|shadow)\b"),
     Severity.HIGH, "Wildcards standing in for a command or file name."),
    ("argument_injection",
     _Containing(r"-exec|-ok|checkpoint-action|--use-|--to-|--upload-|--receive-|--rsh|proxycommand|localcommand|awk |gdb |vi |vim |git -c", r"\bfind\s[^;|&]{1,120}\s-(?:exec(?:dir)?|ok(?:dir)?)\s|(?:^|[\s=])-exec(?:dir)?\s[\w/]{1,40}\s|--checkpoint-action\s?=\s?exec"
                r"|--(?:use-compress-program|to-command|upload-pack|receive-pack|rsh)\s?=|-o\s?['\"]?(?:proxycommand|localcommand)\s?="
                r"|\bg?awk\s[^;|&]{0,40}\{\s?system\s?\(|\b(?:gdb|vim?)\s[^;|&]{0,60}(?:-(?:ex|c)|\+)\s?[:'\"\\]{0,3}!|\bgit\s-c\s?\w{1,20}\.\w{1,30}=\S{0,40}!?"),
     Severity.HIGH, "Program option that starts another command."),
    ("command_value",
     _Containing(r" |bin/", r"=\s?" + _CMD_PATH + r"[\w.-]{1,30}(?:$|\s)|(?:^|=)\s?(?:" + _CMD_PATH + r"[\w.-]{1,30}\s+\S|(?:ls|rm|chmod|chown|cp|mv|mkdir|ps|uname|ifconfig|netstat|df|du)\s+-[a-z0-9]{1,8}(?:$|\s)|chmod\s\+?[\dxs]{1,4}\s"
                r"|(?:cat|tac|less|more|head|tail|nl|ls|rm|xxd|strings|touch|mkdir|dir)\s+(?:-\w{1,6}\s+)?(?:/(?:$|(?:etc|home|tmp|var|usr|opt|root|proc|dev|s?bin|srv|mnt|boot|lib|sys|app|www|data)\b)|~/|\.\./)"
                r"|(?:curl|wget)\s+(?:-[\w-]{1,20}\s+){0,4}['\"]?(?:https?|ftp)://|(?:nc|ncat|telnet)\s(?:-\w{1,6}\s){0,3}\d{1,3}(?:\.\d{1,3}){3}\s\d"
                r"|ping6?\s-[cniw]\s?\d{1,5}\s\S|ps\saux\b|cat\s\w[\w-]{0,40}\.(?:php|conf|ini|env|sh|log)\s?$|(?:dir|type|del)\s(?:/\w\s){0,3}[c-z]:\\)"),
     Severity.MEDIUM, "Value that is a shell command itself."),
    ("shell_construct",
     _Containing(r"<<|{|do |then|>", r"\bcat\s?<<<\s?['\"]?\w|[;|&(]\s?cat\s?<<\s?['\"]?\w|(?:^|[\s=;|&])\{,(?:" + _CMD_STRONG + r"|" + _CMD_WORD + r"\b)|[;|&]\s?\{\s(?:\w{1,16}=\S{0,40}\s)?(?:" + _CMD_STRONG + r"|" + _CMD_WORD + r")\s|(?:^|[;|&=])\s?(?:while|until)\s[^;]{1,80};\s?do\s[^\r\n]{1,200}?;\s?done\b"
                r"|(?:^|[;|&=])\s?for\s\w{1,16}\sin\s[^;]{1,80};\s?do\s[^\r\n]{1,200}?;\s?done\b|(?:^|[;|&=])\s?if\s\[{1,2}\s[^;]{1,120}\]\s?;\s?then\s"
                r"|(?:^|[\s;|&])>{1,2}\s?(?:/dev/null\s2>&1|/(?:var/www|tmp|etc|dev/shm)/[\w./-]{1,60}|~/\.ssh/)"),
     Severity.HIGH, "Shell construct that runs a command (loop, here-string, redirection)."),
    ("reverse_shell_hint", re.compile(r"/dev/tcp/\d|/dev/tcp/[\w.-]{1,80}/\d|\bbash\s+-i\b|\bnc\s+-e\b|\bmkfifo\s"), Severity.CRITICAL,
     "Reverse-shell construction."),
    ("reverse_shell_hint",
     _Containing(r"socat|nc|netcat|/dev/|sh -i|pty.spawn", r"\bsocat\s[^;|&]{0,160}\b(?:exec|system):|\b(?:nc|ncat|netcat)(?:\.\w{1,12})?\s[^;|&]{1,80}\s-[a-z]{0,4}[ec]\s?\S|/dev/udp/[\w.-]{1,80}/\d"
                r"|\b(?:ba|da|z|k)?sh\s-i\s?(?:[<>&|2]|$)|\bpty\.spawn\s?\(|\bexec\s\d{1,3}<>\s?/dev/"),
     Severity.CRITICAL, "Reverse-shell construction."),
    ("windows_command",
     _Containing(r"%|if |cmd|wmic|schtasks|reg|rundll32|script|vssadmin|msiexec|powershell|pwsh", r"\bfor\s(?:/[dflr]\s){0,3}(?:\"[^\"]{0,60}\"\s|[a-z]:\\\S{0,60}\s)?%{1,2}~?[a-z]\s?in\s?\([^()]{0,80}\)\s?do\b"
                r"|\bif\s(?:/i\s)?(?:not\s)?[^\s$(){]{1,60}\s(?:equ|neq|lss|leq|gtr|geq)\s\S{1,60}\s\S"
                r"|\bif\s(?:/i\s)?(?:not\s)?[^\s$(){=]{1,60}\s?==\s?[^\s(){=]{1,60}(?<!:)\s\(?\s?@?(?:echo\s|goto\s|cmd\b|exit\s/b|set\s\w{1,30}=|ping\s|del\s|start\s|call\s:?\w{1,30}\s?$)"
                r"|%\w{1,30}:~\s?-?\d|%comspec%|\bcmd(?:\.exe)?\s(?:/\w\s){0,3}/[ckr]\b|\bwmic\s(?:/\S{1,60}\s)?(?:process|os|useraccount|service|product|qfe|cpu)\b"
                r"|\bschtasks(?:\.exe)?\s/(?:create|run|query)\b|\breg(?:\.exe)?\s(?:query|add|save|delete)\s\"?hk(?:lm|cu|ey_)|\brundll32(?:\.exe)?\s\S{1,80},"
                r"|\b[cw]script(?:\.exe)?\s(?://\w{1,12}\s){0,3}\S{1,80}\.(?:vbs|js|wsf)\b|\bvssadmin(?:\.exe)?\sdelete\b|\bmsiexec(?:\.exe)?\s[^|;&]{0,40}https?:"
                r"|(?:^|[;|&=])\s?(?:powershell|pwsh)(?:\.exe)?\s+(?:-\w|[a-z]:\\|\"|iex|i[rw][rm]\b|\(|&)"
                r"|\b(?:powershell|pwsh)(?:\.exe)?\s[^|;&]{0,80}-(?:nop\b|ep\sbypass|executionpolicy\sbypass|w(?:indowstyle)?\shidden|noprofile)"),
     Severity.HIGH, "Windows batch or download command."),
    ("windows_command",
     _Containing(r"iwr|irm|curl.exe|frombase64|start-|stop-|get-|set-|remove-|copy-|add-mp|new-local|out-file", r"(?:^|[;|&=(])\s?(?:iwr|irm|curl\.exe)\s(?:-\w{1,20}\s)?['\"]?https?:|\bfrombase64string\s?\("
                r"|(?:^|[;|&]|(?<! )=)\s?(?:start-process|get-content|get-childitem|remove-item|set-executionpolicy|add-mppreference|set-mppreference|get-process|stop-process"
                r"|copy-item|start-bitstransfer|get-wmiobject|get-ciminstance|new-localuser|out-file)\s(?:[-'\"$.~/]|[a-z]:|[\w-]{1,40}[.\\/])"),
     Severity.MEDIUM, "PowerShell cmdlet that downloads or runs code."),
    # "&id" and "|id" alone are LOW, see _shell_severity. These say more about where they stand.
    ("chained_command",
     re.compile(_ADDRESS + r"\s?(?:(?:;|\|\||&&)\s?" + _CMD_SHORT + r"\s?;?" + _END + r"|(?:;|\|{1,2}|&&)\s?(?:echo\s\S|expr\s\d))|^" + _ADDRESS + r"\s?&\s?(?:" + _CMD_SHORT + r"\s?$|echo\s\S)"
                r"|" + _WORD_BEFORE + r"(?:\|\||&&)(?:id|ls|dir|pwd|ps|ver|whoami|hostname)(?:\|\||&&|;|\#)?" + _END
                + r"|" + _WORD_BEFORE + r"(?:;|\|{1,2}|&{1,2})\s?[({]\s?" + _CMD_SHORT + r"(?:\s[^&=(){}]{1,80})?\s?;?\s?[)}]" + _END
                + r"|(?:^|=)[\w.:-]{0,60}['\"][)\s]{0,3}(?:;|\|{1,2}|&{1,2})\s?(?:id|ls|dir|pwd|ps|ver|whoami|hostname)\s?(?:(?:;|\|{1,2}|&{1,2}|\#)\s?['\"\#]?)?" + _END
                + r"|\$\(\s?`\s?(?:" + _CMD_SHORT + r"|curl|wget|cat|ping|nslookup)\b"
                r"|[;|]\s?(?:id|ls|pwd|ps|w|who|hostname)\s?(?:;?\s?\#\s?" + _END + r"|\d?>\s?[/&]|\d>\s?\w)"),
     Severity.HIGH, "Short command after an address, or set off so that nothing else fits."),
    ("chained_tool",
     re.compile(r"(?:;|\|{1,2}|&&)\s?(?:(?:dig|tracert|tracepath)\s[@\w-]{1,60}\.\w|(?:arp|sudo)\s-[a-z]" + _END + r"|su\s-\w{0,8}" + _END + r"|route\s(?:print|-n)\b|openssl\s(?:s_client|enc|req)\s-"
                r"|(?:[ef]?grep|g?awk|sed|cut|sort|head|tail|strings|od|xxd|nl)\s[^;|&]{1,60}\s" + _FOLDER + r"|export\s\w{1,30}=\S|shutdown\s[/-][a-z]\b|expr\s\d{1,9}\s[*+-]\s\d"
                r"|(?:which|command\s-v)\s(?:nc|ncat|curl|wget|python\d?|perl|php|ruby|bash|gcc|socat|busybox)" + _END + r"|(?:test|\[)\s-[a-z]\s[\"']?[/$]|(?:\.|source)\s+(?:~|\.)?/\w"
                r"|(?:python[23]?|perl|php\d?|ruby|(?:ba|da|z|k)?sh|cscript)\s+(?:-\w\s)?" + _SCRIPT + r"|\./" + _SCRIPT + r"|(?:tftp|ftpget|ftpput)\s(?:-\w|[\w.-]{1,60}\s)"
                r"|(?<!&&)(?<!&&\s)cd\s+" + _FOLDER[:-1] + r"\b|/(?:var/tmp|tmp|dev/shm)/[\w./-]{1,60}" + _END + r"|\s?(?:head|tail|more|less|nl|tac|xxd|strings)\s[\w-]{1,40}\.(?:php|conf|ini|env|log|py|sh)" + _END + r")"),
     Severity.HIGH, "Separator followed by a system tool with an option or a path."),
    ("windows_command",
     re.compile(r"[;|&]\s?(?:ping\s-n\s\d|timeout\s(?:/t\s)?\d{1,5}" + _END + r"|waitfor\s/|netsh\s(?:adv)?(?:firewall|interface|wlan)\b|sc(?:\.exe)?\s(?:query|create|stop|start|delete|config)\b|icacls\s\S"
                r"|findstr\s/|cmdkey\s/|(?:query|quser)\s?(?:user|session)?" + _END + r"|dir\s+(?:/\w|[c-z]:)|del\s+/|(?:rd|rmdir)\s+/s|taskkill\s/|echo\s+%\w{1,40}%"
                r"|net\s(?:user|localgroup|accounts|share|view|start)(?:\s[^&|;]{0,80}/(?:add|delete|del|domain|active:\w{2,3}))?" + _END + r")"
                r"|\[(?:system\.)?(?:diagnostics\.process|reflection\.assembly|convert|io\.file|net\.webrequest|activator)\]::\w|[&.]\s?\(\s?(?:gcm|get-command)\b|(?:^|[;|&(]|(?<! )=)\s?\$env:\w{2,30}"
                r"|(?:[;|&]|\$\(|&\()\s?(?:get-(?:childitem|process|service|computerinfo|localuser|aduser|command|item|location)|gci|gwmi|gps)\s?(?:[|;)]|\s[-c-z.$][:\w\\]|" + _END + r")"
                r"|(?:^|[;|&=(])\s?iex\s?[$(\"'&]|(?:^|=)net\s(?:user|localgroup)\s[^&|;=]{1,80}\s/(?:add|delete|del|domain)\b"
                r"|(?:^|=)(?:ipconfig|tasklist|whoami|systeminfo)\s/\w{1,12}" + _END),
     Severity.HIGH, "Windows or PowerShell command after a separator."),
    # The name of the parameter says that a command is expected. File managers send cmd=ls and cmd=ping.
    ("command_parameter",
     re.compile(r"(?:^|[?&;]|[{,]\s?\")(?:[\w.\[-]{1,20}[_.\[-])?(?:cmd|command|exec|execute|syscmd|run|shell|shell_?cmd)(?:\[\w{0,20}\]|\])?(?:=|\"\s?:\s?\")\s?"
                r"(?:(?:id|whoami|ifconfig|ipconfig|uname|netstat|systeminfo|tasklist|hostname|printenv|phpinfo|pwd|dir|ps|uptime|lsblk|w|who)(?:\s+[/-]{1,2}\w[\w:-]{0,20}){0,3}\s?(?:\"|" + _END + r")"
                r"|(?:sleep|timeout)\s\d{1,5}\s?(?:\"|" + _END + r")|net\s(?:user|localgroup|view|share)\b|(?:ls|cat|rm|wget|curl|nc|ping|nslookup|dig|type|python\d?|perl|php|find|grep|chmod|echo|touch)\s+\S)"
                r"|(?:[?&;]|[{,]\s?\")(?:cmd|command|exec|entrypoint)(?:=|\"\s?:\s?\")(?:/bin/)?(?:(?:ba|da|z|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|nc|ncat)(?:\"|" + _END + r")"),
     Severity.MEDIUM, "Parameter for a command that holds one."),
    ("server_side_include",
     re.compile(r"<!--\s?\#\s?(?:(?:exec|include|echo|config|fsize|flastmod)\s\w{1,20}\s?=|printenv\b)|<esi:(?:include|inline|vars|assign|eval|debug|try|choose)\b"),
     Severity.HIGH, "Server-side or edge-side include that runs a command, reads a file or shows a variable."),
    # Backslash and letter as typed: some programs turn them into a line break later.
    ("escaped_newline",
     re.compile(r"(?:^|=)[\w.:'\"-]{0,60}(?:\\[nr]){1,2}\s?(?:" + _CMD_PATH + r"\w|(?:" + _CMD_SHORT + r"(?:\s[-/|>][^&=]{0,200})?|(?:curl|wget|sleep|ping|cat|nslookup|echo)\s[^&=]{1,200})(?:\\[nr]|\s?[;\#|])?" + _END + r")"),
     Severity.HIGH, "Written-out line break followed by a shell command."),
    ("code_execution",
     re.compile(r"(?:^|[=\"'{])\s?\$\{\s?@?" + _PHP_PROOF + r"\s?\(|^[^'\"]{0,300}['\"][)\]}]{0,4}\s?[;.]\s?@?(?:" + _PHP_PROOF + r"\s?\(|echo\s(?:['\"`]|" + _PHP_PROOF + r"\s?\())"
                r"|\bfilter(?:\[\w{0,10}\])=(?:system|exec|passthru|shell_exec|assert|call_user_func|phpinfo)" + _END),
     Severity.MEDIUM, "PHP call in the middle of a string, or named as a filter."),
    ("argument_injection",
     re.compile(r"(?:^|=)--?(?:output(?:-document)?|post-file|body-file|upload-file|use-askpass|init-script|eval-command)(?:=|\s)\s?@?" + _FOLDER + r"\w"),
     Severity.MEDIUM, "Program option that reads or writes a file of the server."),
    ("command_substitution",
     _Containing("$(|shell|`", r"[&;|'\"=]\s?\$\(\s?(?:id|whoami|uname)\s?[;|&)]|\$\{?shell\}?\s-\w{0,3}c\b|(?:^|=)[\w.:-]{1,60}`\s?(?:sleep\s\d{1,4}|ping\s-\w\s[^`]{1,60})\s?`"),
     Severity.HIGH, "Command substitution $(...) / backticks."),
    ("command_parameter",
     _Containing("entrypoint", r"\"entrypoint\"\s?:\s?\"(?:id|whoami|ifconfig|uname|pwd|ps|ls|(?:cat|curl|wget|nc|ping|python\d?|perl|sh|bash)\s[^\"]{1,200})\""),
     Severity.MEDIUM, "Parameter for a command that holds one."),
    # The value is one word up to the separator, and nothing follows the command.
    ("chained_command",
     _Containing("sleep|timeout|ls|pwd|uname|ifconfig|netstat|reboot|poweroff|halt|expr|tftp", _WORD_BEFORE + r"(?:[;|]\s?(?:ls|pwd|uname|ifconfig|netstat)\s?[;|]" + _END + r"|(?:;|\|{1,2}|&{1,2})(?:(?:sleep|timeout)\s\d{1,4}\s?[;&|]?" + _END
                 + r"|(?:reboot|poweroff|halt)" + _END + r"|expr\s\d{1,9}\s\\?[*+-]\s\d|tftp\s\S))"),
     Severity.HIGH, "Short command after an address, or set off so that nothing else fits."),
    ("command_value", _Containing("bin/", r"^" + _CMD_PATH + r"(?:id|ls|cat|sh|bash|zsh|ps|uname|whoami|nc|ncat|wget|curl|perl|python\d?|sleep|ping|env|netstat|ifconfig)\s?$"), Severity.MEDIUM,
     "Value that is a shell command itself."),
]

# Source code of the application's own language, given where a value was expected.
_CODE = [
    ("code_injection",
     re.compile(r"\b__import__\s?\(\s?['\"(]|(?:\(\)|\[\]|''|\"\"|\{\})\.__class__\b|__class__\.__(?:bases?|mro)__"
                r"|\$?\{\s?\$\{\s?@?\w{1,40}\s?\(|\$\{@\w{1,40}\s?\("
                r"|\b(?:system|eval|assert|include|require|(?:include|require)_once|exec|passthru|shell_exec|popen|file_put_contents|unserialize)[\s(@]{1,4}\$_(?:get|post|request|cookie|server)\b"
                r"|\$_(?:get|post|request|cookie|server)\s?\[[^\]\[]{1,40}\]\s?\("
                r"|\b(?:array_(?:map|filter|walk|reduce)|u[ak]?sort|register_shutdown_function|register_tick_function|iterator_apply|ob_start|forward_static_call)\s?\([^()]{0,60}['\"](?:system|exec|passthru|shell_exec|assert|phpinfo|popen)['\"]"
                r"|\bchr\s?\(\s?\d{1,3}\s?\)\s?\.\s?chr\s?\(|\d\]\(\s?['\"]?(?:ls|id|uname|whoami|pwd)\b[^()]{0,40}\)|\)\(\s?['\"](?:ls|id|uname|whoami|pwd|cat)\b[^()]{0,40}\)"
                r"|^[^'\"]{0,300}['\"][\s)\]}.;+]{1,8}@?(?:" + _PHP_CALL + r"|phpinfo|var_dump|print_r|die|require)\s?\("
                r"|(?:^|[\s?&=])-d\s?\+?(?:allow_url_(?:include|fopen)|auto_(?:prepend|append)_file|disable_functions|open_basedir|cgi\.force_redirect)\b"
                r"|\bconstructor\.constructor\s?\(|\.constructor\s?\(\s?['\"]\s?return\b|(?:^|[=;'\"])\s?function\s?\(\s?['\"]\s?return\b"
                r"|['\"]\.execute\s?\(\s?\)|@(?:grabconfig|grabresolver|asttest)\s?\(|<%\s?(?:eval|execute(?:global)?)[\s(]+request\b"
                r"|(?:^|=)\s?[=+@-][^|\r\n]{0,60}\|\s?'[^']{1,80}'\s?![a-z]{1,3}\d"),
     Severity.HIGH, "Program code that the application would have to run."),
    ("code_injection",
     re.compile(r"\bsubprocess\.(?:popen|check_output|check_call|call|run|getoutput)\s?\(|\bopen\s?\(\s?['\"]/(?:etc|proc|var|home|root)/|(?:^|=)globals\s?\(\s?\)\s?\["
                r"|(?:^|[=;'\"(.{])\s?@?(?:print|echo|die|exit|var_dump|print_r|printf|exit)[\s(@]{1,3}(?:(?:md5|sha1|phpinfo|getenv|file_get_contents|system|shell_exec|passthru|php_uname|phpversion"
                r"|getcwd|get_current_user|scandir|ini_get|chr|call_user_func)\s?\(|(?<!die )`|\$_(?:get|post|request|cookie|server)\b)"
                r"|(?:^|[=;])\s?(?:include|require)(?:_once)?[\s(]+['\"](?:/(?:etc|proc|tmp|var)/|https?:|ftp:|php:|data:)"
                r"|\b(?:kernel\.(?:system|exec|spawn|open)|io\.popen|os\.execute|loadstring)\s?[('\"]|(?:^|=)%x[({|]\w"
                r"|^(?:global\.)?process\.(?:env|exit|cwd|kill|pid|version)\b[\w.]{0,60}(?:\([^()]{0,20}\))?\s?;?\s?$"
                r"|(?:^|[=;('\"])\s?require\s?\(\s?['\"](?:node:)?(?:fs|os|net|vm|http|dns)['\"]\s?\)\s?\.\s?\w"
                r"|^(?:while|for)\s?\(\s?(?:;;|[!+-]{0,3}[\w\[\]'\"`]{1,12}|new date)\s?\)\s?(?:;|\{\s?\}|$)"
                r"|\bgroovy\.(?:lang|util)\.\w|\bgroovyshell\b|<%@\s?(?:page|import|language|webhandler)\b|(?:^|[=;'\"(])\s?response\.write\s?\(\s?[\d'\"(]"
                r"|\bsystem\.diagnostics\.process(?:startinfo)?(?:\]::|\.start\b|\s?\()|<cf(?:execute|script|file|query|http|output)\b"
                r"|^=(?:hyperlink|importxml|importdata|importhtml|importfeed|webservice)\s?\(\s?['\"]"),
     Severity.MEDIUM, "Program code given as a value."),
    # Conditions of small template languages that hand the text on to PHP: {if:1)echo ...;if(1}
    ("code_injection",
     _Containing("{if", r"\{if[:-][^{}]{0,60}?\b(?:echo|print|eval|assert|system|exec|passthru|phpinfo|file_put_contents|die)\b\s?[^{}\s]"),
     Severity.HIGH, "Program code that the application would have to run."),
]

_SEP = r"(?:[/\\]|0x2f|0x5c){1,4}"
# One step up, also with something between dots and separator that a decoder drops.
_UP = r"(?:(?:\.|0x2e){2,4}[; \x01-\x1f]{0,2}" + _SEP + r"(?:\." + _SEP + r")?)"
# Name and address of a parameter that is handed another site's address.
_NAME_START = r"(?:^|[?&;]|[{,]\s?\")"
_NAME_END = r"(?:\[\w{0,30}\]|\])?(?:=|\"\s?:\s?\")"
_REMOTE = r"(?:https?|ftps?):/{1,3}"
# The whole value is a path, rather than text that mentions one.
_VALUE = r"(?:^|[=\x00]|\.[/\\]|file:/{0,2})"
_PARAMETER = r"(?:=|\":\s?\")"
_IMAGE = r"[^&\s\"]{0,200}\.(?:png|jpe?g|gif|svg|webp|ico|css|m?js|woff2?)(?:[&?#\"\s]|$)"
# Files that hold settings, keys or records of a server, rather than something to download.
_SETTINGS = r"(?:conf|cnf|cfg|config|ini|env|properties|log|err|pid|sock|sqlite3?|pem|key|htpasswd|bak|old)"
_LOG_NAME = r"(?:[\w.-]{0,40}(?:access|error)[_-]?logs?|passwd|shadow|my\.cnf)"

_TRAVERSAL = [
    ("dot_dot_slash", _Climb(_UP + r"{3}|(?:^|[=/\\])" + _UP + r"{2}|(?:\.\.2f){3}"), Severity.HIGH,
     "Directory traversal sequence."),
    # One step is enough in a parameter (?file=../config.php), where relative links are
    # rare; images, styles and scripts are the exception.
    ("dot_dot_slash",
     re.compile(_PARAMETER + _UP + r"(?!" + _IMAGE + r")"),
     Severity.MEDIUM,
     "Parameter that starts by climbing out of its directory."),
    ("dot_dot_slash",
     re.compile(r"\bfilename\s?=\s?\"[^\"]{0,200}\.\.[/\\]"),
     Severity.MEDIUM,
     "Name of an upload that climbs out of a directory."),
    # ../var/log/x is no link inside a site, whatever follows.
    ("dot_dot_slash",
     _Containing("..|0x2e", r"^" + _UP + r"{1,2}(?:etc|var|usr|opt|proc|root|srv|windows|winnt|inetpub|xampp)" + _SEP + r"[\w.@+-]{1,60}(?:" + _SEP + r"[\w.@+-]{1,60}){0,10}(?:\x00|" + _END + r")"),
     Severity.MEDIUM, "Path that climbs up to a directory of the system."),
    # '../../lib/x' is an ordinary relative import or link.
    ("dot_dot_slash", re.compile(_UP + r"{2}"), Severity.LOW,
     "Relative path climbing two directories."),
    ("sensitive_file",
     re.compile(r"[/\\]etc[/\\]{1,4}(?:passwd|shadow|master\.passwd|sudoers)|(?<![\s`(])(?:boot|win)\.ini\b|/proc/(?:self|\d+)/(?:environ|cmdline|fd|maps|status)"
                r"|win(?:dows|nt)[/\\]{1,4}(?:system\.ini|repair[/\\]|system32[/\\]{1,4}(?:drivers|config|cmd\.exe))"
                r"|\.ssh/(?:id_|authorized_keys)|\.aws/credentials|" + _VALUE + r"/{0,4}web-inf/"
                r"|" + _VALUE + r"[/\\]{0,4}(?:private/)?etc[/\\]{1,4}(?:hosts|issue|group|motd|fstab|crontab|passwd|shadow)(?:\x00|" + _END + r")"),
     Severity.HIGH,
     "Attempt to read a sensitive system file."),
    ("sensitive_file",
     re.compile(r"(?:^|[=/\\])\.(?:git/(?:config|head|index)|svn/entries|env|ht(?:access|passwd)|bash_history)(?:\.\w{1,12})?(?:[?\x00]|" + _END + r")"
                r"|" + _VALUE + r"/{1,4}(?:(?:private/)?etc|proc|root|run/secrets|dev/shm|var/(?:log|lib|mail|spool|run|db)|usr/local/(?:etc|apache2?|php\d?))/[\w./@-]{2,200}(?:\x00|" + _END + r")"),
     Severity.MEDIUM,
     "Request for a private dotfile or absolute system path."),
    # From the start of a path, so that text which mentions such a file is left alone.
    ("private_file",
     re.compile(r"(?:^|=)/{0,2}(?:[\w.-]{1,40}/){0,6}(?:\.(?:ssh|aws|azure|gnupg|kube|docker|claude|codex|cursor|windsurf|continue|cline|zed|vscode|idea|aider|gemini|junie|kiro|roo)/[\w.-]"
                r"|\.(?:npmrc|netrc|pgpass|my\.cnf|pypirc|git-credentials|dockercfg|ds_store)(?:$|[?&])"
                r"|wp-content/(?:debug|errors?)\.log|wp-config\.php[.~_])"
                r"|^/(?:[\w.-]{1,40}/){0,6}[\w-]{1,60}\.sql(?:\.(?:zip|gz|bz2|xz|7z|tar))?(?:$|[?&])"),
     Severity.MEDIUM, "Request for editor, credential, log or database dump files."),
    # Browsers and crawlers resolve ".." in a path before they send it.
    ("path_climb",
     re.compile(r"^/(?:[^?\s]{0,300}/)?\.\.(?:;/|\\\w)|^/[\w-]{1,40}\.\./[\w.]"
                r"|^/(?:[^?\s]{0,300}/)?\.\.[/\\;][^?\s]{0,200}\.\.(?:[/\\;])(?![^?\s]{0,200}\.(?:png|jpe?g|gif|svg|webp|ico|css|m?js|woff2?)(?:[?\#\s]|$))"),
     Severity.MEDIUM, "Path that still climbs out of a directory when it arrives."),
    ("private_file",
     re.compile(r"(?:=|\":\s?\")[^&\s\"]{0,120}\b(?:wp-config\.php|web\.config|appsettings\.json)(?:$|[&\"\s])|^/@fs/(?:etc|proc|root|home|var|users|windows|[a-z]:)[/\\]"),
     Severity.MEDIUM, "Parameter that names a configuration file, or a path outside the project."),
    ("sensitive_file", re.compile(r"^/{1,4}(?:proc|sys/(?:block|bus|class|devices|firmware|kernel))/[\w.-]"), Severity.MEDIUM,
     "Request for the kernel's own files."),
    ("remote_include",
     re.compile(r"=(?:https?|ftp)://\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?/[^&\s?]{0,120}\.(?:php\d?|phtml|jspx?|aspx?|txt|sh)(?![\w.])"),
     Severity.MEDIUM, "Parameter pointing at a script on a bare IP address."),
    # ?url= and ?next= carry addresses all day, and so does ?page= in statistics. A name that
    # asks for a template does not, nor for a script: its output would be of no use there.
    ("remote_include",
     re.compile(_NAME_START + r"(?:(?:[\w.\[-]{1,20}[_.\[-])?(?:include|inc|require|template|tpl|layout|theme|skin|module|plugin|partial|controller)(?:_?(?:file|path|name))?"
                + _NAME_END + _REMOTE + r"[^&\s\"?=#]{0,200}\.(?:php\d?|phtml|phar|inc|txt|jspx?|aspx?|cgi|pl|py|sh)"
                r"|(?:file|filename|file_?path|path|lang|language|locale|header|footer)" + _NAME_END + _REMOTE + r"[^&\s\"?=#]{0,200}\.(?:php\d?|phtml|phar|inc))"
                r"(?:$|[?&\"\s])"),
     Severity.MEDIUM, "Parameter for a template or file that names a script on another server."),
    ("remote_include",
     re.compile(_NAME_START + r"(?:[\w.\[-]{1,20}[_.\[-])?(?:include|inc|require|template|tpl|layout|theme|skin|module|plugin|page|file|path|lang|language|view|content|header|footer|dir|folder|document|doc)"
                + _NAME_END + _REMOTE + r"[^&\s\"?=#]{1,200}(?:\.(?:txt|inc|dat|gif|jpe?g|png|log)\?{1,2}(?:$|[&\"\s])"
                r"|[/_-](?:(?:web)?shell|c99|r57|cmd|backdoor)\d{0,3}(?:\.(?:php\d?|phtml|txt|inc|jspx?|aspx?|gif|jpe?g))?(?:$|[?&\"\s]))"),
     Severity.MEDIUM, "Parameter for a file that names a remote file, cut off with '?' or called a shell."),
    ("remote_include",
     re.compile(_NAME_START + r"(?:[\w.\[-]{0,40}(?:abs(?:olute)?_?path|inc(?:lude)?_?(?:path|dir|file)|(?:root|lib|class|module|plugin)_(?:path|dir)|doc(?:ument)?_?root)|globals\[\w{1,40})"
                + _NAME_END + _REMOTE + r"[\w\[]"),
     Severity.MEDIUM, "Setting for a directory of the application that names another server."),
    ("stream_wrapper",
     re.compile(r"\bphp://(?:filter|input|output|std(?:in|out)|fd|memory|temp)|\b(?:expect|phar|zip|rar|compress\.\w{1,6}|glob|ogg)://"
                r"|\bdata:(?://)?text/plain\s*[;,]|\bfile:(?:/{2,4}|//(?:localhost|127\.0\.0\.1)/)(?:etc|proc|var|root|dev|windows|[a-z]:)[/\\]"
                # "<?php" and "<?=" in Base64; "<?xml" of an SVG image starts differently
                r"|\bdata:[^,\s]{0,80};base64,(?:pd9wa|pd89)|\bdata:application/x-(?:httpd-)?php\b"),
     Severity.HIGH,
     "Stream wrapper (php://, phar://, file://) used for file inclusion."),
    ("stream_wrapper", re.compile(r"\bssh2\.(?:shell|exec|tunnel|sftp|scp)://"), Severity.HIGH,
     "PHP wrapper that opens an SSH connection."),
    ("stream_wrapper",
     re.compile(r"(?:^|=|\":\s?\")(?:(?:view-source:)?file:/{1,4}(?:localhost/)?(?:home|usr|opt|srv|app|tmp|users|private|etc|proc|root|var)/[\w.]"
                r"|jar:(?:file|https?|ftp):|classpath\*?:/?[\w/-]{1,80}\.(?:ya?ml|xml|properties)\b|unix:/{1,3}[\w./-]{1,80}\.sock\b)"),
     Severity.MEDIUM, "Address of a local file or of a file inside an archive."),
    # Whole values that name a file of the server by its full path.
    ("server_file",
     re.compile(_VALUE + r"/{1,4}(?:(?:var/(?:www|adm|cache|backups?|opt|apache2?|htmp)|usr/(?:local|share|lib(?:64)?|src|home|pkgsrc|etc))/(?:[\w./@+-]{0,200}\.(?:"
                + _SETTINGS + r"|xml|ya?ml|php\d?|inc|sql|db|passwd)|(?:[\w.@+-]{1,60}/){0,8}" + _LOG_NAME + r")"
                r"|(?:opt|srv|home/[\w.-]{1,40})/(?:[\w./@+-]{0,200}\.(?:" + _SETTINGS + r"|sql|db)|(?:[\w.@+-]{1,60}/){0,8}(?:" + _LOG_NAME
                + r"|(?:database|secrets?|credentials|config|application|server|tomcat-users)\.(?:ya?ml|xml)))"
                r"|private/var/[\w./-]{2,200}|tmp/sess_\w{1,80}|dev/fd/\d{1,3}|\.dockerenv"
                r"|(?:system/|users/[\w.-]{1,40}/)?library/(?:preferences|keychains|launch(?:daemons|agents)|application support|webserver|logs|cookies|caches|coreservices)/[\w./ -]{1,200}\.(?:plist|keychain(?:-db)?|binarycookies|db|log|conf))" + _END
                + r"|" + _PARAMETER + r"/(?:app|code|workspace|www|htdocs|apache\d?|php\d?|xampp|lampp)/(?:[\w./@+-]{0,200}\.(?:" + _SETTINGS
                + r"|sql)|(?:[\w.@+-]{1,60}/){0,8}(?:" + _LOG_NAME + r"|(?:database|secrets?|credentials)\.ya?ml))(?:\"|" + _END + r")"),
     Severity.MEDIUM, "Full path of a settings, log or source file on the server."),
    ("windows_file",
     re.compile(r"(?:^|=|\":\s?\")(?:[/\\]{1,4}(?:[?.]\\)?)?(?:%(?:systemdrive|systemroot|windir|programdata|programfiles|appdata|userprofile)%[/\\]{1,4}"
                r"|[a-z]:[/\\]{1,4}(?:windows|winnt|inetpub|xampp|wamp\w{0,4}|appserv|programdata|program files(?: \(x86\))?|php\d?|apache\w{0,10}|mysql\w{0,8}|nginx|tomcat\w{0,3}|logs"
                r"|users[/\\]{1,4}[^/\\&\"=]{1,40}[/\\]{1,4}(?:appdata|\.\w{2,12}))[/\\]{1,4})[^&\"=<>|*?]{0,250}"
                r"(?:\.(?:" + _SETTINGS + r"|xml|txt|inf|ps1|bat|reg|evtx?|mdf|sql|db|php\d?|aspx?|jspx?|asa|passwd|id_\w{2,8})|[/\\](?:access|error)_logs?|[/\\](?:sam|ntuser\.dat))"
                r"(?:\"|" + _END + r")"
                r"|(?:=[/\\]|^\\)[/\\]{0,3}(?:windows|winnt|inetpub|xampp|wamp\w{0,4}|appserv|program files(?: \(x86\))?)[/\\]{1,4}[^&\"=<>|*?]{0,250}(?:\.(?:" + _SETTINGS
                + r"|xml|php\d?|aspx?)|[/\\](?:access|error)_logs?)" + _END
                + r"|(?:^|=)(?:\\\\(?:[?.]\\[a-z]:\\|[\w.-]{1,80}\\(?:[a-z]\$|admin\$|ipc\$)|[\w.-]{1,80}\\[^&\"=<>|*?]{1,200}\.(?:php\d?|phtml|jspx?|aspx?|dll|exe|ps1|bat|vbs|hta)" + _END + r"))"),
     Severity.MEDIUM, "Full path of a system, settings or log file on Windows, or a network share."),
    ("private_file",
     re.compile(r"(?:^|[=/])~?\w{0,32}/(?:[\w.@-]{1,40}/){0,6}\.(?:(?:ba|z|k|a|c|tc|fi)?sh|python|node_repl|mysql|psql|sqlite|irb|pry|rediscli|mongo|dbshell)_?history" + _END
                + r"|(?:^|=)/{0,2}(?:[\w.-]{1,40}/){0,6}\.config/(?:gcloud|gh|hub|rclone|doctl|op|composer|git)/[\w.]"
                r"|(?:^|=)~\w{0,32}/\.(?:ssh|aws|azure|gnupg|kube|docker|config|netrc|npmrc|pgpass|my\.cnf|env|git-credentials|(?:bash|zsh)rc|profile)(?:/[\w./-]{1,120})?" + _END
                + r"|(?:^|=)[^\s=?]{0,200}/(?:web|meta)-inf/(?:web\.xml|context\.xml|classes/|lib/|config/|manifest\.mf|maven/|[\w-]{1,40}\.(?:xml|properties))"
                r"|(?:^|=)(?:web|meta)-inf/\w[\w./-]{0,120}\.\w{2,10}" + _END
                + r"|" + _PARAMETER + r"[^&\s\"=]{0,120}[/\\](?:tomcat-users\.xml|httpd\.conf|php\.ini|my\.cnf|database\.yml|applicationhost\.config|id_(?:rsa|dsa|ecdsa|ed25519))(?:$|[&\"\s])"),
     Severity.MEDIUM, "Parameter or path that names a history, key or settings file."),
    ("sensitive_file", _Containing("etc", r"[/\\]etc[/\\]{1,4}(?:\.[/\\]{1,4}){1,8}(?:passwd|shadow|hosts|issue|group)\b|(?:^|=)(?:\.[/\\]{1,4}){0,3}etc/(?:passwd|shadow)" + _END),
     Severity.HIGH, "Attempt to read a sensitive system file."),
    ("server_file",
     _Containing(".ini|.conf|.cnf|log|wtmp", r"(?:^/{1,3}(?:etc|usr|var|opt|srv|bin|home|private|volumes|system|web|www|conf|logs|php\d?|apache\d?|xampp|lampp)|=/{1,3}[\w.@+-]{1,60})/{1,3}(?:[\w.@+-]{1,60}/{1,3}){0,8}(?:php\.ini|(?:httpd|apache2?|nginx|postgresql|pg_hba|proftpd|vsftpd|php-fpm|smb|sshd_config|lighttpd|cpanel)\.conf|my\.cnf"
                 r"|(?:access|error)[._]logs?|lastlog|wtmp|xferlog)" + _END),
     Severity.MEDIUM, "Full path of a settings, log or source file on the server."),
    ("windows_file",
     _Containing(":", r"(?:^|=)(?:file:/{1,3})?[a-z]:[/\\]{1,4}(?:winnt|inetpub|xampp|wamp\w{0,4}|appserv|php\d?|sysprep|minint|\$recycle\.bin|system volume information"
                 r"|windows[/\\]{1,4}(?:system32|syswow64|repair|debug|panther|temp|serviceprofiles))(?:[/\\]{1,4}[^&\"=<>|*?]{0,250})?" + _END),
     Severity.MEDIUM, "Full path of a system, settings or log file on Windows, or a network share."),
    ("stream_wrapper", _Containing("convert.", r"(?:^|[=|/])convert\.(?:iconv\.[\w./-]{2,40}\.\w|base64-(?:en|de)code|quoted-printable-(?:en|de)code)"), Severity.MEDIUM,
     "Filter of PHP that changes a file while it is read."),
    # One step inside a path is enough where it leads to a file of settings or data.
    ("path_climb",
     _Containing("/../", r"^/[^?\s]{0,300}/\.\./[^?\s]{0,200}\.(?:xml|json|conf|cfg|ini|env|ya?ml|sql|sqlite|db|log|properties|bak|key|pem|config)(?:$|[?#])"), Severity.MEDIUM,
     "Path that still climbs out of a directory when it arrives."),
    # Copies that editors and administrators leave behind show the source.
    ("private_file",
     _Containing(".php|.jsp|.asp|.inc|.config|.py|.rb|backup|dump|database|htdocs|wwwroot|public_html",
                 r"^/(?:[\w.-]{1,40}/){0,6}[\w.-]{1,60}\.(?:php\d?|jspx?|aspx?|inc|config|py|rb)(?:~|\.(?:bak|old|orig|save|sw[op]|tmp|copy|dist|zip|gz))(?:$|\?)"
                 r"|^/(?:[\w-]{1,30}/)?(?:backup|dump|database|htdocs|wwwroot|public_html)s?\.(?:zip|rar|7z|tar|tgz|tar\.gz|gz|bak)(?:$|\?)"),
     Severity.MEDIUM, "Request for a copy that shows source code or data."),
]

# Expression delimiters of the common template engines.
_OPEN = r"(?:\{\{|[$#*@%]\{|<%=?|\{%|@\()"

_SSTI = [
    ("template_expr",
     re.compile(r"(?:\{\{|[#*%]\{|<%=?|@\((?![^{}<>]{0,20}\[))[^{}<>]{0,20}?\d\s*[*+/-]\s*'?\d|\$\{\s*'?\d+'?\s*[*]\s*'?\d+'?\s*\}"
                r"|" + _OPEN + r"[^{}<>]{0,80}?(?:__(?:class|globals|init|import|builtins|mro|subclasses)__|\bsubclasses\b"
                r"|java\.|\bgetruntime\b|\bgetclass\(|\bos\.(?:system|popen)\(|\bfilter\(.system|#_?\w{1,30}\s*=)"
                r"|\{\{[^{}<>]{0,80}?(?:\b_self\b|\bconstructor\b|\bcycler\b|\blipsum\b|\bjoiner\b|\|\s?attr\s?\("
                r"|\bconfig(?:\s*[}|]|\.items)|\bself\s*[.\[}]|\brequest(?:\s*\}|\.application|\[))"
                r"|\{%\s*(?:import\s+os|debug)\b"
                r"|<\#assign\b|\?new\(\)|\#set\s*\(\s*\$\w|\{/?php\}"
                r"|\.__(?:subclasses|globals|builtins|mro)__\b|\#_memberaccess\b|\bt\(java\."),
     Severity.HIGH, "Template expression evaluating code (SSTI)."),
    ("template_expr", re.compile(r"@\{\s?\[[^\[\]{}]{0,40}(?:qx|system|exec|open|`|::)[^\[\]]{0,80}\]\s?\}"), Severity.HIGH,
     "Perl expression interpolated into a string."),
    ("template_expr", re.compile(r"(?:^|=)[^@]{0,40}@\{\s?\[[^\[\]]{1,80}\]\s?\}"), Severity.MEDIUM,
     "Perl expression interpolated into a string."),
    # Objects and functions that no placeholder in a mail or page needs. {{ user.name }},
    # ${param.x} and {{ config('app.name') }} stay LOW.
    ("template_object",
     re.compile(r"\{\{[^{}]{0,120}?(?:\bsettings\.(?:secret_key|databases|debug)|\bconfig\[|\bapp\.request\.server\b"
                r"|\|\s?(?:map|sort|reduce|filter|find)\s?\([^(){}]{0,40}['\"](?:system|exec|passthru|shell_exec|popen|assert|phpinfo|call_user_func)['\"]"
                r"|\bfile_excerpt\b|['\"]__?[a-z]{1,12}['\"]\s?[+~]?\s?['\"][a-z]{1,12}_{1,2}['\"]|\brange\s?\(\s?\d{7,}|['\"]%c['\"]\s?%|\bclass\.protectiondomain\b)"
                r"|(?:\{\{|\{!!|\{%|<%|#\{|@\{|\$\{)[-=\s]{0,3}(?:system|shell_exec|passthru|popen|proc_open|phpinfo|exec|eval)\s?\("
                r"|(?:\{\{|\{%|<%|[#$]\{)[^{}<>]{0,60}?\b(?:global|globalthis|root|this)\.process\b"
                r"|<%[-=\s]{0,3}(?:`|%x|(?:file|io|dir|kernel|open3|pty)\.(?:open|read|popen|entries|glob|readlines|new|exec|system|spawn|capture\w{0,4})|(?:eval|execute(?:global)?)[\s(]+request\b)"
                r"|#\{\s?(?:`|%x|(?:file|io|dir|kernel|open3)\.(?:open|read|popen|entries|glob|readlines|exec|system|spawn))"
                r"|\{%-?\s?(?:for\s\w{1,20}(?:\s?,\s?\w{1,20})?\sin\sconfig\b|import\s(?:subprocess|sys|socket)\b|(?:include|extends)\s?['\"]/(?:etc|proc|var|tmp)/)"
                r"|\{(?:self::|smarty_internal_\w{1,40}::|\$smarty\.template_object\b)|\{\s?(?:include|fetch)\s(?:file=)?['\"]?/(?:etc|proc|var|tmp)/"
                r"|\bt\((?:org|javax|com|sun|java)\.\w|__\$\{[^{}]{0,200}\}__|[$#*%]\{[^{}]{0,60}(?:''|\"\")\.(?:get)?class\b"
                r"|[$#*%]\{[^{}]{0,60}\bclass\.(?:getresource|forname|classloader|protectiondomain)\b|#context\["
                r"|(?<![\w.])@(?:javax?|org|com|ognl|sun)\.[\w.$]{3,100}@\w"
                r"|\$\{[^{}]{0,80}\?(?:api|eval|interpret|new)\b|<#(?:include|import)\s?['\"]/|[<\[]#\w{1,12}\s[^<>]{0,60}\.data_model\b"
                r"|#(?:include|parse)\s?\(\s?['\"]/|#evaluate\s?\(\s?['\"$]|\$\w{1,20}\.(?:getclass\s?\(|class\.(?:forname|inspect|getresource)\b|getservletcontext\b)"
                r"|@\(?\s?(?:system|microsoft)\.(?:\w{1,30}\.){1,4}\w{1,30}\s?\(|<g:evaluate\b|\bxmlns:\w{1,12}\s?=\s?['\"]jelly\b"),
     Severity.HIGH, "Template expression reaching for the server's objects, files or commands."),
    ("template_object",
     re.compile(r"\{\{\s?(?:\d{1,10}\s\d{1,10}\s?\}\}|_context\s?[|}]|dump\s?\(|`[^`{}]{1,100}`\s?\}\}|request\.(?:args|environ|values|form|cookies|headers|files)\b)"
                r"|(?:^|=)\s?(?:~?\{|\[[=%])\s?\d{1,10}\s?\*\s?\d{1,10}\s?(?:\}|%?\])|\{%-?\s?(?:print\b|if\s['\"]?\d{1,10}['\"]?\s?(?:==|[*<>])\s?['\"]?\d)"
                r"|\{\$smarty\.(?:version|const|server|env|current_dir)\b|\{expression\s?=\s?['\"]"
                r"|[$#%]\{\s?(?:(?:application|session|request|page)scope\b|pagecontext\b|facescontext\b|session\.(?:setattribute|getservletcontext)\b|os\.(?:environ|popen|system|listdir)"
                r"|self\.(?:module|template|context)\b|\.(?:version|data_model|globals|vars|main|template_name|current_template_name)\b|open\s?\(\s?['\"])"
                r"|\[#(?:assign|include|import|list|macro)\s|#foreach\s?\(\s?\$\w|@\{\s?(?:var|string|int)\s\w{1,30}\s?=|<%-?\s?import\s\w|<jsp:(?:include|forward|usebean|setproperty|scriptlet|expression)\b"
                r"|\[%-?\s?(?:perl|rawperl|(?:use|include|process|insert)\s[\w/.'\"-]{1,60}\s?-?%\])|@php\b[^@]{1,200}@endphp\b"),
     Severity.MEDIUM, "Template expression that asks for the engine's own objects."),
    ("template_expr", _Seq(r"\{\{", r"\}\}"), Severity.LOW, "Template placeholder."),
    ("template_expr", _Seq(r"\$\{", r"\}"), Severity.LOW, "Template placeholder."),
    ("template_expr", _Seq(r"<%=", r"%>"), Severity.LOW, "Template placeholder."),
]

_JNDI = [
    ("jndi_lookup",
     re.compile(r"\$\{(?:jndi:|::-|(?:lower|upper):|(?:env|sys|ctx|main|java|date|bundle|map):[^{}]{0,60}(?::-|'))"
                r"|\bjndi:(?:ldaps?|rmi|dns|iiop|nis|corba|http)"),
     Severity.CRITICAL,
     "JNDI lookup expression (Log4Shell-style) — remote class loading."),
]

_XXE = [
    ("external_entity",
     re.compile(r"<!entity\s|<xi:include\b|<!doctype\s+(?!html\b)[\w:.-]{1,80}\s+(?:system|public)\s+[\"']"), Severity.HIGH,
     "XML external entity or XInclude."),
    ("internal_subset", re.compile(r"<!doctype\s+[^<>\[]{1,200}\["), Severity.MEDIUM,
     "XML document defining its own DTD."),
    ("external_entity",
     re.compile(r"\bxmlns:\w{1,20}\s?=\s?['\"]\s?https?://www\.w3\.org/2001/xinclude[^\r\n]{0,300}?<\s?\w{1,20}:include\b"), Severity.HIGH,
     "XML external entity or XInclude."),
    ("stylesheet_injection",
     re.compile(r"<xsl:[a-z-]{2,30}\s[^<>]{0,200}(?:\b(?:document|unparsed-text|doc)\s?\(\s?['\"](?:/|\.\./|\w{2,8}:)|\bsystem-property\s?\(|\bphp:function(?:string)?\s?\()"
                r"|<xsl:(?:include|import|result-document)\s[^<>]{0,80}href\s?=\s?['\"](?:\w{2,8}:|/)|<(?:msxsl|xalan|lxslt):(?:script|component)\b"
                r"|\bxmlns:\w{1,20}\s?=\s?['\"](?:https?://php\.net/xsl|https?://xml\.apache\.org/(?:xalan|xslt)/java|java:|https?://exslt\.org/common/document|urn:schemas-microsoft-com:xslt)"),
     Severity.HIGH, "XSLT stylesheet that reads files or calls functions."),
    ("stylesheet_injection",
     re.compile(r"<\?xml-stylesheet\b[^<>]{0,200}\bhref\s?=\s?['\"](?:https?:|//|data:|file:|ftp:)"), Severity.MEDIUM,
     "XML document asking for a stylesheet from another place."),
]

_SSRF = [
    ("cloud_metadata",
     re.compile(r"\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b|//100\.100\.100\.200\b|\b2852039166\b|\b0xa9fea9fe\b"
                r"|\b0xa9\.0xfe\.|\b0251\.0?376\.|\[fd00:ec2::254\]|\[::ffff:a9fe:|//192\.0\.0\.192\b"),
     Severity.HIGH, "Cloud metadata address — credential theft via SSRF."),
    ("obfuscated_address",
     re.compile(r"://(?:[^/@\s]{0,60}@)?(?:2130706433|0x7f[0-9a-f.x]{1,20}|0177\.|127\.\d{1,3}(?:[:/]|$)|0(?:[:/]|$)|\[::ffff:)"
                r"|://[\w.-]{0,60}(?:127|10|169|192)[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3}\.(?:nip|sslip|xip)\.io"),
     Severity.HIGH, "Internal address written in an unusual form."),
    # One to three parts instead of four, or a number too large for an address.
    ("obfuscated_address",
     re.compile(r"://(?:[^/@\s]{0,60}@)?(?:\d{8,20}|0x[0-9a-f]{8,20}|\d{1,3}\.\d{5,10}|\d{1,3}\.\d{1,3}\.\d{4,8})(?:[:/?\#&]|$)"),
     Severity.MEDIUM, "Address written as one large number."),
    ("internal_scheme", re.compile(r"\b(?:gopher|dict|tftp|netdoc)://\S"), Severity.HIGH,
     "URL scheme used to reach internal services."),
    ("internal_name", re.compile(r"://(?:host\.docker\.internal|kubernetes\.default(?:\.svc)?)\b"), Severity.MEDIUM,
     "Name that only resolves inside a container network."),
    ("internal_name",
     re.compile(r"(?:^|=|://)(?://)?(?:[^/@\s=]{0,60}@)?(?:(?:host|gateway|kubernetes)\.docker\.internal|kubernetes\.default\.svc(?:\.cluster\.local)?"
                r"|localhost\d?\.localdomain\d?|(?:[\w-]{1,40}\.)?(?:lvh\.me|localtest\.me|vcap\.me))(?:[:/?\#&]|$)"),
     Severity.MEDIUM, "Name that leads to the server itself or into its network."),
    # Scanners prove a hidden request by having it arrive at one of these public services.
    ("callback_host",
     re.compile(r"[/\\=@.\"](?:oast\.(?:fun|pro|live|site|online|me)|interact\.sh|oastify\.com|burpcollaborator\.net|dnslog\.(?:cn|store)|ceye\.io"
                r"|requestbin\.net|bxss\.me|xss\.ht)(?:[:/?\#&\"'\\\s<]|$)"),
     Severity.MEDIUM, "Address of a service that scanners use to catch requests made by the server."),
    ("internal_address",
     re.compile(r"://(?:[^/@\s]{0,60}@)?(?:localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1?\]|10\.\d|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"),
     Severity.LOW, "URL pointing at a loopback or private address."),
]

_REDIRECT = [
    # Browsers read "/\\host" and "//host" as another site, while a check may take it for a path of this one.
    ("foreign_host",
     re.compile(r"(?:^|=)(?:https?:)?(?:/\\|\\/)[/\\]{0,3}(?:[\w-]{1,63}\.){1,4}[a-z]{2,12}(?:[/\\?\#&\s]|$)"
                r"|^//(?:[\w-]{1,63}\.){1,4}(?!(?:php\d?|html?|js|css|aspx?|jspx?|png|jpe?g|gif|svg|ico|txt|xml|json|map|zip|gz|pdf|do|cgi)(?:[/?\#]|$))[a-z]{2,12}(?:/?$|/(?:%|\.\.))"),
     Severity.MEDIUM, "Address of another site, written so that it passes for a path."),
]

_CRLF = [
    ("header_injection",
     re.compile(r"^\S{0,1000}[ ]?[\r\n]\s*(?:set-cookie\s*:\s*[\w-]+=|location\s*:\s*(?:https?:)?//|content-(?:length\s*:\s*\d|type\s*:\s*\w+/)"
                r"|transfer-encoding\s*:|access-control-[\w-]{1,40}\s*:|x-[\w-]{1,40}\s*:|refresh\s*:\s*\d|bcc\s*:\s*\S{1,80}@|http/\d)"
                r"|^\S{0,1000}(?:\r\n|\n){2}\s*<(?:html|script|body|svg|img)\b"),
     Severity.HIGH, "Line break followed by an HTTP header (response splitting)."),
    ("protocol_injection",
     re.compile(r"^(?!```)\S{0,1000}[ ]?[\r\n]\s*(?:(?:get|post|head|put|delete|options)\s\S{1,300}\shttp/\d|mail\sfrom\s?:\s?<|rcpt\sto\s?:\s?<"
                r"|auth\s(?:login|plain)\b|[a-z]\w{0,9}\s(?:append|select|login|list|fetch)\s[\"\w])"),
     Severity.HIGH, "Line break followed by a second HTTP request or a mail command."),
    ("protocol_injection",
     re.compile(r"^\S{0,1000}[ ]?[\r\n]\s*(?:[a-z]{1,4}\d{1,6}\s(?:append|authenticate|copy|create|delete|examine|expunge|fetch|list|login|logout|rename"
                r"|search|select|status|store|subscribe|uid)\b|(?:dele|retr|uidl)\s\d{1,6}\b|top\s\d{1,6}\s\d{1,6}\b|apop\s\S{1,60}\s[0-9a-f]{32}\b)"),
     Severity.MEDIUM, "Line break followed by an IMAP or POP3 command."),
    # No page has a line break in its address, so any header after one is telling there.
    ("header_injection",
     re.compile(r"^/[^?\s]{0,500}[\r\n]\s?[a-z][\w-]{2,40}\s?:\s?\S|^\S{0,300}\\r\\n\s?(?:set-cookie|location|content-(?:type|length)|x-[\w-]{1,40})\s?:"),
     Severity.MEDIUM, "Line break followed by an HTTP header (response splitting)."),
]

def _base64_of(*names: str):
    """Match the names inside Base64 text, as written and in lower case. Three bytes become
    four characters, so a name looks different at each of three positions; the characters at
    its ends that also depend on the neighbours are left out."""
    cores = set()
    for name in names:
        for spelling in {name, name.lower()}:
            for shift in range(3):
                text = base64.b64encode(b"\0" * shift + spelling.encode()).decode().rstrip("=")
                whole = (shift + len(spelling)) * 8 // 6
                cores.add(text[-(-shift * 8 // 6):whole].lower())
    return re.compile("|".join(sorted(map(re.escape, cores))))


_DESER = [
    ("php_object", re.compile(r"(?:^|[\s=;{:|\"'])o:\+?\d{1,4}:\"[\w\\]{1,80}\":\d{1,4}:\{"), Severity.HIGH,
     "Serialised PHP object."),
    # Base64 of a Java stream header, or the bytes in hex.
    ("java_object",
     re.compile(r"(?:^|[=\s\"':])(?:ro0ab[q-x][\w+/=]{8}|aced0005[0-9a-f]{8})"
                r"|\b(?:chained|clone|constant|instantiate|invoker)transformer\b|\b(?:instantiate|prototype(?:clone|serialization))factory\b|\bwhileclosure\b|[.$]forclosure\b|\bcommons\.collections4?\.functors\.\w"
                r"|\b(?:templatesimpl|jdbcrowsetimpl|annotationinvocationhandler|badattributevalueexpexception)\b"),
     Severity.HIGH, "Serialised Java object or a class known from Java gadget chains."),
    ("java_class",
     re.compile(r"\bjava\.lang\.(?:classloader|process(?:builder|impl)|runtime)\b|\bnew\s(?:java\.lang\.)?processbuilder\s?\("
                r"|\bclass(?:\.module)?\.classloader\b"),
     Severity.MEDIUM, "Java class used to start processes or load code."),
    # A class name as the whole value or name of a field; in text it is only a topic.
    ("java_class",
     re.compile(r"(?:^|[=>&\"'(])(?:com\.opensymphony\.xwork2?|ognl\.\w|org\.apache\.struts2\.\w|javax\.script\.script|javax\.naming\.(?:initial|spi\.)"
                r"|java\.(?:net\.urlclassloader|rmi\.(?:server|registry|naming)|lang\.(?:reflect|invoke)\.\w|(?:\w{1,20}\.){0,3}(?:runtime|processbuilder)\b))"
                r"[\w.$]{0,80}\s?(?:$|[=&\"'<)(])"),
     Severity.MEDIUM, "Name of a Java class that loads code, given as a value."),
    ("java_encoded", _base64_of("InvokerTransformer", "InstantiateTransformer", "InstantiateFactory", "PrototypeCloneFactory", "ChainedTransformer",
                                "ProcessBuilder", "ScriptEngineManager", "TemplatesImpl", "JdbcRowSetImpl", "java.lang.Runtime", "getRuntime"),
     Severity.MEDIUM, "Base64 text that contains the name of a Java class used in attacks."),
    ("node_function", re.compile(r"_\$\$nd_func\$\$_"), Severity.HIGH, "Serialised JavaScript function (node-serialize)."),
    # The same in Base64: O:8:"... , the header of .NET's BinaryFormatter, and a Python pickle with its length.
    ("php_object", _Containing("tzo", r"(?:^|[=:\"'\s])tzo[w-z0-5](?:[mno][dtjz]oi|oi[i-l])[\w+/=]{8}"), Severity.HIGH, "Serialised PHP object."),
    ("dotnet_object", _Containing("aaeaaad/////|aaqaaap////|abaaaa////", r"aaeaaad/////|aaqaaap////8|abaaaa////"), Severity.HIGH, "Serialised .NET object (BinaryFormatter)."),
    ("python_object", _Containing("gasv", r"(?:^|[=:\"'\s])gasv[\w+/]{1,3}aaaaaaa[\w+/=]{8}"), Severity.HIGH, "Serialised Python object (pickle)."),
]

_PROTO = [
    ("prototype_pollution", re.compile(r"(?:^|[?&=;]\s?)__proto__\s?[.\[]\s?[\w'\":-]{1,60}\]?\s?="), Severity.HIGH,
     "Property name that changes the prototype of every JavaScript object."),
    ("prototype_pollution",
     re.compile(r"(?:^|[?&])[\w.\[\]-]{0,60}(?:__proto__|\bconstructor\]?[.\[]prototype\b)[\w.\[\]-]{0,60}="
                r"|[\"']__proto__[\"']\s?:\s?[{\[\"]|[\"']constructor[\"']\s?:\s?\{\s?[\"']prototype[\"']"),
     Severity.HIGH, "Property name that changes the prototype of every JavaScript object."),
]

_CLASSES: List[Tuple[str, list]] = [
    ("sqli", _SQLI),
    ("nosql", _NOSQL),
    ("ldap", _LDAP),
    ("xpath", _XPATH),
    ("xss", _XSS),
    ("cmdi", _CMDI + _CODE),
    ("traversal", _TRAVERSAL),
    ("ssti", _SSTI),
    ("jndi", _JNDI),
    ("xxe", _XXE),
    ("ssrf", _SSRF),
    ("redirect", _REDIRECT),
    ("crlf", _CRLF),
    ("deser", _DESER),
    ("proto", _PROTO),
]
_MULTILINE = {"newline_command", "header_injection", "protocol_injection"}

# What a value must contain before a signature is worth running, since most values
# contain nothing of the kind. One entry per listing of a technique, in the order above.
# An entry is a list of conditions that must all hold; a condition is a list of texts
# separated by spaces, one of which must be present. "~" stands for a space inside such
# a text, "~?" for one that may be there, LF and CR for a line break, SLICE for ":~", HOME for "~/".
# This only saves time: a signature without an entry always runs. tests/test_prefilter.py
# proves from each pattern that it cannot match a text that fails its conditions.
_NEEDS: Dict[str, List[Tuple[str, ...]]] = {
    "boolean_tautology": [("or and having || &&", "= < > ' \" like true exists")],
    "union_select": [("union", "select values")],
    "stacked_query": [("; ' \"", "drop insert update delete create alter truncate exec shutdown declare"),
                      ("; ' \"", "begin declare set select prepare call copy create exec grant into handler show attach backup reconfigure waitfor")],
    "query_operator": [("$", ": [")],
    "server_script": [("do ; || &&", "date sleep while for this. db.")],
    "heavy_query": [("from repeat rpad lpad replicate connect regexp_substring", ", < (")],
    "quote_operator": [("' \"",), ("'",)],
    "subquery": [("( ;", "select")],
    "sql_functions": [
        ("( waitfor xp_", "sleep benchmark waitfor xp_ load_file extractvalue updatexml randomblob gtid_subset dbms utl ctxsys"
                          " ascii ord hex length mid substr elt make_set"),
        ("( ; @@ analyse", "chr char convert cast analyse @@ select"),
        ("xp_ sp_ sleep",),
        ("( = xp_ sp_ master immediate", "chr char unhex cast select fn_ sys_context xmltype openrowset backup exec e(")],
    "server_functions": [("(", "' \"", "lo_ pg_ dblink sys_ load_extension openrowset opendatasource")],
    "blind_condition": [
        ("' \" iif make_set generate_series", "or and || && iif make_set generate_series", "( like is regexp glob"),
        (":: \u2018 \u2019",),
        ("' \"", "-> #> @> <@ ? or and"),
        ("or and having where || &&", "= like is < !", "@ ( 0x ' \""),
        ("' \"", "or and having where || &&"),
        ("or and || && where", "= < > like is in or", "-- # /* where true false"),
        ("or and || &&", "( @@", "= < > like regexp between in is"),
        ("when if( if~( elt( elt~( nullif decode", "= < >")],
    "schema_enumeration": [("information_schema sqlite_master sys pg_catalog all_ user_ mysql.user rdb$",),
                           ("from join", "pg_ sqlite_schema msysobjects dba_ v$ sys mysql. performance_schema")],
    "file_write": [("file", "into load")],
    "order_by_probe": [("by", "order group"), ("by", "order group", "-- # /*")],
    "quote_comment": [("' \"", "-- # /*")],
    "sql_comment_terminator": [("--~ #",)],
    "operator_injection": [("$", ": ["), ("$", ":")],
    "js_injection": [("' \"", "; || &&", "return =")],
    "filter_injection": [("= | & !", ")( )~( (| (& (~| (~&"), ("=", ")& )| )~& )~|"), (")!(", "=")],
    "expression_injection": [("count name string substring contains starts-with doc unparsed-text position last | string-length", "( |"),
                             (":: /*[",)],
    "script_tag": [("<", "script"), ("<", "script scr\u0131pt scri\u0307pt"), (), ("<", "script"), (":script adw-",)],
    "event_handler": [("=", "on")],
    "js_uri": [(":", "= url( data", "pt: pt~: p~t: p~t~: data"), (":", "pt: pt~: p~t: p~t~:")],
    "svg_vector": [("<", "=", "svg")],
    "img_onerror": [("<", "=", "onerror")],
    "html_injection": [("iframe style object embed applet", "srcdoc expression binding behavio data"),
                       ("<", "meta base style"),
                       ("datasrc ?import text/x-scriptlet livescript: xmlns:xss vmlframe bgsound layer applet link formaction import $.getscript [color [size [font [img [url",)],
    "indirect_call": [("` [", "call apply [] window self top parent globalthis frames"),
                      ("settimeout setinterval document. window.",), ("( [ `", "alert confirm prompt eval [' [\" [` [~' [~\" [~` function settimeout setinterval")],
    "js_breakout": [("( `", "' \" eval", "alert confirm prompt eval fetch import print"), ("( `", "alert confirm prompt eval fetch import")],
    "markup_breakout": [("<", ">", "' \" </")],
    "data_theft": [("document.cookie localstorage sessionstorage innerhtml location",)],
    "stylesheet_injection": [("<xsl: <msxsl: <xalan: <lxslt: xmlns:",), ("<?xml-stylesheet",)],
    "shell_metachars": [("; | & =` =~`",)],
    "pipe_to_shell": [("|",)],
    "newline_command": [("LF CR",)],
    "command_substitution": [("$( `",), ("$( ${ `",), ("$( `", "id whoami uname ifconfig")],
    "shell_expansion": [("$ifs ${ifs ()",)],
    "split_command": [("' \" \\ $@",), ("$ ^ ``",)],
    "shell_glob": [("/", "? * [", "?? cat head tail less more nl tac xxd"),
                   ("/", "* [ ?", "bin/ etc/ proc/ root/ [b]in/ b[i]n/ bi[n]/ [e]tc/ e[t]c/ et[c]/ [u]sr/ u[s]r/ us[r]/"
                                  " /cat /sh /bash /nc /id /ls /wget /curl /whoami /passwd /shadow")],
    "shell_construct": [("<( <<< {cat, {ls, {curl, {wget, {nc, {ping, {echo, ()",),
                        ("cat~?<< {, ;~?{~ |~?{~ &~?{~ do~ then >~?/ >~?HOME",)],
    "windows_command": [("% exist defined errorlevel certutil bitsadmin regsvr32 mshta iex .downloadstring powershell",),
                        ("invoke- net.webclient",),
                        ("for~ SLICE %comspec% ~equ~ ~neq~ ~lss~ ~leq~ ~gtr~ ~geq~ == cmd wmic schtasks reg~ reg.exe rundll32 cscript wscript vssadmin"
                         " msiexec powershell pwsh", "% if~ cmd wmic schtasks reg~ reg.exe rundll32 cscript wscript vssadmin msiexec powershell pwsh"),
                        ("iwr irm curl.exe frombase64 start- stop- get- set- remove- copy- add-mp new-local out-file",),
                        ("; | & $( ]:: gcm get- $env: iex net~ ipconfig tasklist whoami systeminfo",
                         "ping~ timeout waitfor netsh sc~ sc.exe icacls findstr cmdkey query quser dir~ del~ rd~ rmdir taskkill echo~ net~ ]:: gcm get- $env:"
                         " gci gwmi gps iex ipconfig tasklist whoami systeminfo")],
    "argument_injection": [(), ("-output -post-file -body-file -upload-file -use-askpass -init-script -eval-command",)],
    "script_upload": [("=", '"', ".", "filename")],
    "code_execution": [("( <?php", "system exec passthru popen proc_open phpinfo getruntime <?php"),
                       ("( <?", "<? $ ') \") '~) \"~) system exec passthru popen sockopen proc_open eval assert create_function call_user_func base64_decode gz rot13 _contents readfile show_source"
                        " highlight_file curl_ unserialize move_uploaded_file ini_set putenv"),
                       ("child_process process. ._load function",),
                       ("${ ' \" filter", "echo filter phpinfo print var_dump md5 sleep die exit system exec passthru popen sockopen proc_open eval assert create_function call_user_func base64_decode gz rot13 _contents readfile show_source"
                        " highlight_file curl_ unserialize move_uploaded_file ini_set putenv")],
    "chained_tool": [("; | & $( =` =~`",),
                     ("; | && -wrapper", "apt dnf yum pacman pip~ pip3~ docker kubectl helm ansible terraform tcpdump nmap masscan crontab useradd usermod userdel"
                                         " iptables ssh scp rsync tmux vi~ vim~ nano gdb strace cpulimit bridge -wrapper"),
                     ("; | &&", "dig~ tracert tracepath arp~ sudo su~ route openssl grep awk sed~ cut~ sort~ head~ tail~ strings~ od~ xxd nl~ export shutdown expr"
                                " which command~ test~ [~- source .~ python perl php ruby sh~ cscript ./ tftp ftpget ftpput cd~ /tmp/ /shm/ more~ less~ tac~")],
    "chained_command": [("; | & $(",)],
    "wrapped_command": [("sudo doas nohup setsid trace xargs env timeout stdbuf sh~- command builtin exec eval time nice"
                         " whoami wget curl ifconfig ipconfig uname netstat nslookup powershell pwsh bash systeminfo tasklist ncat chmod busybox phpinfo cmd.exe",)],
    "command_value": [("bin/ ls~ rm~ chmod~ chown~ cp~ mv~ mkdir~ ps~ uname~ ifconfig~ netstat~ df~ du~ cat~ tac~ less~ more~ head~ tail~ nl~ xxd~"
                       " strings~ touch~ dir~ curl~ wget~ nc~ ncat~ telnet~ ping~ ping6~ type~ del~",)],
    "command_parameter": [("= \"", "cmd command exec run shell entrypoint")],
    "server_side_include": [("<!-- <esi:",)],
    "escaped_newline": [("\\n \\r",)],
    "reverse_shell_hint": [("/dev/tcp/ -i -e mkfifo", "/dev/tcp/ bash nc mkfifo")],
    "dot_dot_slash": [(".. 0x2e", "/ \\ 0x 2f"), (".. 0x2e", "= :", "/ \\ 0x"), ("filename", "../ ..\\"), (), (".. 0x2e", "/ \\ 0x")],
    "sensitive_file": [
        ("etc/ etc\\ .ini /proc/ windows/ windows\\ winnt/ winnt\\ .ssh/ .aws/ web-inf/",),
        (".git/ .svn/ .env .htaccess .htpasswd .bash_history /etc/ /proc/ /root/ /var/ /usr/local/ run/secrets/ /dev/",),
        ("/proc/ /sys/",)],
    "private_file": [(".ssh .aws .azure .gnupg .kube .docker .claude .codex .cursor .windsurf .continue .cline .zed .vscode .idea .aider .gemini .junie .kiro .roo"
                      " .npmrc .netrc .pgpass .my.cnf .pypirc .git-cred .ds_store .sql wp-content/ wp-config.",), ("wp-config web.config appsettings /@fs/",),
        ("history /. .config/ -inf/ tomcat-users httpd.conf php.ini my.cnf database.yml applicationhost id_",)],
    "server_file": [("var/ usr/ opt/ srv/ home/ tmp/sess .dockerenv dev/fd library/ /app/ code/ workspace/ www/ htdocs/ apache php xampp/ lampp/",)],
    "windows_file": [(":/ :\\ %/ %\\ \\ =/", "systemdrive systemroot windir programdata programfiles appdata userprofile windows winnt inetpub xampp wamp"
                                                 " appserv program~files php apache mysql nginx tomcat logs users \\\\")],
    "path_climb": [("../ ..\\ ..;",)],
    "dom_proof": [("document.", "alert confirm prompt")],
    "foreign_host": [("/\\ \\/ //", ".")],
    "callback_host": [("oast interact.sh burpcollaborator dnslog ceye.io requestbin bxss.me xss.ht",)],
    "remote_include": [("=http =ftp", "."), ("=http =ftp \"http \"ftp", ".", "include inc require template tpl layout theme skin module plugin partial controller file path lang locale header footer",
                                                   ".ph .inc .txt .jsp .asp .cgi .pl .py .sh"),
        ("=http =ftp \"http \"ftp", ".txt .inc .dat .gif .jp .png .log shell c99 r57 cmd backdoor"),
        ("=http =ftp \"http \"ftp", "path inc _dir root globals[")],
    "stream_wrapper": [("php:// expect:// phar:// zip:// rar:// compress. glob:// ogg:// file: data:",),
        ("ssh2.",), ("file: jar: classpath unix:",)],
    "template_expr": [("{{ #{ *{ %{ ${ $@{ @{ {% {php} {/php} <% @( <# ?new() #set .__ #_memberaccess t(java.",), ("@{",), ("@{", "["), ("{{", "}}"), ("${", "}"), ("<%=", "%>")],
    "code_injection": [("__import__ .__class__ __class__.__ {~?${ ${@ $_get $_post $_request $_cookie $_server array_ usort uasort uksort"
                        " register_ iterator_apply ob_start forward_static_call .~?chr ]( )( allow_url_ auto_prepend_ auto_append_"
                        " disable_functions open_basedir cgi.force constructor~?( '~?return \"~?return .execute @grab @asttest <% <!--"
                        " <esi: '~?! system~?( exec~?( passthru~?( popen~?( sockopen~?( proc_open~?( eval~?( assert~?( create_function~?("
                        " call_user_func~?( call_user_func_array~?( base64_decode~?( gzinflate~?( gzuncompress~?( str_rot13~?("
                        " _contents~?( readfile~?( show_source~?( highlight_file~?( curl_init~?( curl_exec~?( unserialize~?("
                        " move_uploaded_file~?( ini_set~?( putenv~?( phpinfo~?( var_dump~?( print_r~?( die~?( require~?(",),
                       ("( ' \" process. ` $_ %x{ %x| <% <cf groovy system.diagnostics",
                        "subprocess open~?( globals md5 sha1 phpinfo getenv file_get_contents system~?( shell_exec passthru php_uname"
                        " phpversion getcwd get_current_user scandir ini_get chr~?( call_user_func ` $_ include~?( include~?' include~?\""
                        " include_once require~?( require~?' require~?\" require_once kernel. io.popen os.execute loadstring %x"
                        " process.env process.exit process.cwd process.kill process.pid process.version while~?( for~?( fs' fs\" os' os\""
                        " net' net\" vm' vm\" dns' dns\" http' http\" groovy <%@ response.write <cf system.diagnostics =hyperlink =import"
                        " =webservice")],
    "template_object": [("{{ {% {!! #{ @{ ${ *{ %{ {self {smarty_internal {$smarty {~?include {~?fetch <% <# [# #include #parse #evaluate #context[ $ @ t(org t(java t(com t(sun <g: xmlns:",),
        ("{ [= [% [# <% #foreach <jsp: @php",)],
    "jndi_lookup": [("${ jndi:",)],
    "external_entity": [("<!entity <xi:include <!doctype",), ("xmlns:",)],
    "internal_subset": [("[", "<!doctype")],
    "cloud_metadata": [("169.254.169.254 metadata.google.internal 100.100.100.200 2852039166 0xa9 0251. [fd00: [::ffff: 192.0.0.192",)],
    "obfuscated_address": [("://", "://0 @0 ://127. @127. 2130706433 ://[::ffff: @[::ffff: ip.io"),
        ("://",)],
    "internal_scheme": [("gopher:// dict:// tftp:// netdoc://",)],
    "internal_name": [("://host.docker ://kubernetes.",),
        ("docker.internal kubernetes.default localdomain lvh.me localtest.me vcap.me",)],
    "internal_address": [("://", "localhost 127.0.0.1 0.0.0.0 [:: ://10. @10. 192.168. 172.")],
    "header_injection": [("LF CR",), ("LF CR \\r\\n",)],
    "protocol_injection": [("LF CR",),
        ("LF CR",)],
    "php_object": [("o:", ":{")],
    "java_object": [("ro0ab aced0005 transformer .functors. templatesimpl jdbcrowsetimpl annotationinvocationhandler"
                     " badattributevalueexpexception instantiatefactory prototypeclonefactory prototypeserializationfactory closure",)],
    "java_class": [("java.lang. processbuilder classloader",),
        ("java. javax. ognl. com.opensymphony. org.apache.struts2.",)],
    # Pieces that every one of the encoded names contains.
    "java_encoded": [("w50aw udgl bnrp w1wb zzm9y zvcm1 nnmb3 ltcg zhy3r z2luz ywn0b ywdlc yw5hz yb3rv yb2nl y2vzc vpbgr pkymn",)],
    "node_function": [("_$$nd_func$$_",)],
    "prototype_pollution": [("__proto__", "="), ("= :", "__proto__ constructor")],
}
_SPELLED = {"LF": "\n", "CR": "\r", "SLICE": ":~", ">HOME": ">~/", "> HOME": "> ~/"}


def _spelled(entry: str) -> Iterator[str]:
    for t in entry.split():
        for u in (t.replace("~?", ""), t.replace("~?", "~")) if "~?" in t else (t,):
            u = u.replace("~", " ")
            yield _SPELLED.get(u, u)


_Condition = Tuple[str, ...]


class _Signature(NamedTuple):
    category: str
    technique: str
    matcher: Any
    severity: Severity
    description: str
    needs: Tuple[_Condition, ...]


def _with_needs() -> List[_Signature]:
    out = []
    for category, sigs in _CLASSES:
        nth: Dict[str, int] = {}
        for technique, rx, sev, desc in sigs:
            n = nth[technique] = nth.get(technique, -1) + 1
            entries = _NEEDS.get(technique, [])
            needs = tuple(tuple(_spelled(texts)) for texts in (entries[n] if n < len(entries) else ()))
            if isinstance(rx, _Containing):     # says itself what it needs
                needs, rx = needs or (tuple(rx.any_of),), rx.pattern
            out.append(_Signature(category, technique, rx, sev, desc, needs))
    return out


_SIGNATURES = _with_needs()

# Looking for each of these texts takes longer than most signatures do. So a text is looked for only if
# its rarest pair of characters is there. These are the most common pairs in ordinary text, addresses, log
# lines and user agents, the commonest first; a bad choice costs time, nothing else.
_COMMON_PAIRS = ("ine reanert lethatcoon torntn deenesheteits argestomhtrotito fsendttngrimelld loetcttpliowprlamaouapraaledr isne"
                 "veiofodohaeleciltacaadod neaplunurassichuss/ac//o ceics::/trpspeamubid.cnsrswibeho20tufipo1. lpaaykess/pemtsbuos"
                 "ncnaolebptdigirtbi00g ulof (mput eieblotwehidsldl eemimodasu10not_nuef gwnopsaoowoumnlepuenioaocivabsh/dclavfacr"
                 "iavapiifag05ckrgki/1ewsclsrrvif hu/atyt.evpuirt/upigbo.1grs.so.0rybadu) tmog0.ipmb.gikexe.mlciwab.uicuobrlrme/qu"
                 "ok30/sru -/ribh fuuct-rc21msm /c19au- brpp02eii.immml,rkltaieygsypizrv/iua/unkixgue_/elu/hks06tcbs25cseqo-ffjep/")
_RANK = {_COMMON_PAIRS[i:i + 2]: i for i in range(0, len(_COMMON_PAIRS), 2)}


def _rarest_pair(text: str) -> str:
    return max((text[i:i + 2] for i in range(max(1, len(text) - 1))), key=lambda pair: _RANK.get(pair, len(_COMMON_PAIRS)))


# Every condition is one bit of a number, and a text has the bits of all conditions that it fulfils.
_BITS: Dict[_Condition, int] = {}
for _sig in _SIGNATURES:
    for _texts in _sig.needs:
        _BITS.setdefault(_texts, 1 << len(_BITS))


def _by_pair() -> Dict[str, Tuple[Tuple[str, int], ...]]:
    bits: Dict[str, int] = {}
    for texts, bit in _BITS.items():
        for t in texts:
            bits[t] = bits.get(t, 0) | bit
    out: Dict[str, Tuple[Tuple[str, int], ...]] = {}
    for t, all_bits in bits.items():
        out[_rarest_pair(t)] = (*out.get(_rarest_pair(t), ()), (t, all_bits))
    return out


_TEXTS = _by_pair()
# The same for a piece of JSON without a quote inside a string: the quotes around its strings are no attempt to leave one.
_TEXTS_IN_JSON = {**_TEXTS, '"': tuple((t, sum(b for texts, b in _BITS.items() if t in texts and "'" not in texts) if t == '"' else bits)
                                       for t, bits in _TEXTS['"'])}
_PAIRS = frozenset(_TEXTS)
_CHECKED = [(category, sum(_BITS[texts] for texts in set(sig.needs)), sig) for sig in _SIGNATURES for category in ("", sig.category)]
_CANDIDATES = {category: [(bits, sig) for c, bits, sig in _CHECKED if c == category] for category in {c for c, _, _ in _CHECKED}}


def _possible(text: str, only: str = "", texts: Dict[str, Tuple[Tuple[str, int], ...]] = _TEXTS) -> List[_Signature]:
    """The signatures that can match a text, of all or of one category."""
    here = 0
    for pair in chain(_PAIRS.intersection(text), _PAIRS.intersection(map(add, text, text[1:]))):
        for t, bits in texts[pair]:
            if t in text:
                here |= bits
    return [sig for bits, sig in _CANDIDATES[only] if bits & here == bits]


def scan_payload(value: str, where: str = "", ml: bool = False) -> List[Finding]:
    """
    Inspect a single value (one query param, header, or body field) and return
    all findings. Evasion checks run on the raw value; attack-class checks run
    on the normalised value. *ml* also asks the trained model, see :mod:`sentineld.ml`.
    """
    if value is None:
        return []
    raw = _text(value)
    if not raw:
        return []

    attacks = _scan_classes(raw, where)
    hides_attack = any(f.severity >= Severity.MEDIUM for f in attacks)
    found = _scan_evasion(raw, where, hides_attack) + attacks
    return found + _ask_model(raw, where, found) if ml else found


def _ask_model(value: str, where: str, found: List[Finding]) -> List[Finding]:
    """What the trained model says about a value that the signatures did not object to."""
    if any(f.severity >= Severity.MEDIUM for f in found):
        return []
    from .ml import judge       # loads the model
    return judge(value, where)


# "?fields=name|id" and "?q=dog & cat" look just like the shortest shell probes.
# Keep them as LOW context only so --min-severity MEDIUM stays quiet on field lists.
_PLAIN_WORD = re.compile(
    r"(?:(\|)|=?&)\s*(?:id|cat|dir|date|sort|find|host|more|time|who|type|set|ls|ps)\s?"
)


# "127.0.0.1|id" is input for a ping form, not a list of fields.
_AFTER_ADDRESS = re.compile(r"(?<![\w.])(?:\d{1,3}(?:\.\d{1,3}){3}|localhost)\s?$")


def _shell_severity(rx, text: str, default: Severity) -> Severity:
    """Lower than *default* only if every match is one of those ambiguous forms."""
    worst = Severity.LOW
    for m in rx.finditer(text):
        plain = _PLAIN_WORD.fullmatch(m.group().rstrip("|"))
        if not plain:
            return default
        # A closing pipe means a table row: | 10.0.0.1 | host |
        if _AFTER_ADDRESS.search(text[max(0, m.start() - 20):m.start()]) \
                and not text[m.end():].lstrip().startswith("|"):
            worst = Severity.MEDIUM
    return worst


def _findings(signatures: Iterable[_Signature], matching: Callable[[_Signature], Optional[str]],
              spaced: str, where: str) -> List[Finding]:
    """One finding for each technique. *matching* gives the form of the text that a signature matches."""
    out: Dict[Tuple[str, str], Finding] = {}
    for sig in signatures:
        category, technique, rx, sev, desc, _ = sig
        if (category, technique) in out:
            continue
        text = matching(sig)
        if text is not None:
            if technique == "shell_metachars":
                sev = _shell_severity(rx, text, sev)
            out[category, technique] = Finding(category, technique, sev, desc, where, spaced[:120])
    return list(out.values())


def _scan_classes(raw: str, where: str, only: str = "") -> List[Finding]:
    """Match the attack signatures, or those of one category."""
    folded = _decode_and_fold(raw)
    spaced, stripped = _norm_forms(folded)
    forms = (spaced,) if stripped == spaced else (spaced, stripped)
    # Everything a signature may look at; joining the forms can only add candidates.
    everything = spaced if folded == spaced else " ".join((folded, *forms))

    def matching(sig: _Signature) -> Optional[str]:
        # Line-break signatures need the text before whitespace is collapsed.
        return next((t for t in ((folded,) if sig.technique in _MULTILINE else forms) if sig.matcher.search(t)), None)

    return _findings(_possible(everything, only), matching, spaced, where)


# A long JSON document has nearly every text of _NEEDS somewhere, so nearly every signature would run over all of it.
# In pieces, few signatures are worth running on each. The overlap keeps what lies on a border.
_PIECE, _OVERLAP = 800, 300


def _in_pieces(text: str, multiline: Optional[bool], plain_quotes: bool) -> Set[int]:
    """The ids of the signatures that match in one of the pieces: all, or only those that need the line breaks, or
    only the others. A piece begins and ends where the text does not, so the whole text has the last word."""
    settled: Set[int] = set()
    out: Set[int] = set()
    for start in range(0, max(1, len(text) - _OVERLAP), _PIECE):
        piece = text[start:start + _PIECE + _OVERLAP]
        for sig in _possible(piece, "", _TEXTS_IN_JSON if plain_quotes and '\\"' not in piece else _TEXTS):
            if id(sig) in settled or multiline is not None and (sig.technique in _MULTILINE) != multiline:
                continue
            if sig.matcher.search(piece):
                settled.add(id(sig))
                if sig.matcher.search(text):
                    out.add(id(sig))
    return out


_LAYOUT = re.compile(r"[ \t]*[\r\n][ \t\r\n]*")


def _scan_document(raw: str, where: str) -> List[Finding]:
    """What scan_payload finds, for a long and valid JSON document whose fields are also scanned one by one. Only a
    match that reaches over more than one field and more than _OVERLAP characters can be missed."""
    # A string in JSON cannot contain a line break as such, so these only indent the document.
    folded = _decode_and_fold(_LAYOUT.sub(" ", raw))
    spaced, stripped = _norm_forms(folded)
    plain_quotes = raw.count('"') == folded.count('"')      # decoding made none
    if folded == spaced == stripped:
        matches = [(spaced, _in_pieces(spaced, None, plain_quotes))]
    else:
        matches = [(folded, _in_pieces(folded, True, plain_quotes)), (spaced, _in_pieces(spaced, False, plain_quotes))]
        if stripped != spaced:
            matches.append((stripped, _in_pieces(stripped, False, plain_quotes)))
    attacks = _findings(_SIGNATURES, lambda sig: next((text for text, ids in matches if id(sig) in ids), None), spaced, where)
    return _scan_evasion(raw, where, any(f.severity >= Severity.MEDIUM for f in attacks)) + attacks


def _text(value) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else str(value)


# Nothing in here can start an attack, so such a field needs no scan of its own.
_HARMLESS = re.compile(r"[\w.,:/@+-]*")
# Text that a site hands around in Base64 can carry an attack past everything that looks at the request.
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{16,20000}={0,2}")
_URL_SAFE = str.maketrans("-_", "+/")
_READABLE = re.compile(r"[\t\r\n -~]+")


def _from_base64(value: str) -> str:
    """The text inside a Base64 value; "" if it is no such value or holds no plain text."""
    value = unquote(value) if "%" in value else value.replace(" ", "+")
    if not _BASE64.fullmatch(value):
        return ""
    value = value.rstrip("=").translate(_URL_SAFE)
    try:
        text = base64.b64decode(value + "=" * (-len(value) % 4)).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return ""
    return text if _READABLE.fullmatch(text) else ""


# Upload scripts of many sites take the name of the file from such a header.
_FILENAME_HEADER = re.compile(r"x[-_.]file[-_.]?name", re.IGNORECASE)


def _query_values(query: str) -> List[str]:
    return [value if eq else name for name, eq, value in (part.partition("=") for part in query.split("&"))]


def _body_values(body: str) -> List[str]:
    """The strings of a JSON document, or the values of a form; [] for anything else."""
    text = body.strip()
    if text[:1] in ("{", "["):
        try:
            # An object becomes a list of its names and values, so that a name given twice keeps both values.
            todo = [json.loads(text, object_pairs_hook=lambda pairs: [x for pair in pairs for x in pair])]
        except (ValueError, RecursionError):
            return []
        out: List[str] = []
        while todo:
            node = todo.pop()
            if isinstance(node, str):
                out.append(node)
            elif isinstance(node, list):
                todo.extend(node)
        return out
    return _query_values(text) if "=" in text and "\n" not in text else []


def _with_fields(whole: str, values: List[str], where: str, ml: bool = False) -> List[Finding]:
    """Scan *whole* and each field. Some signatures depend on where a value
    starts, and a quote in an earlier field must not hide an attack in a later one."""
    is_document = len(whole) > 2 * _PIECE and bool(values) and whole.lstrip()[:1] in ("{", "[")
    best = {(f.category, f.technique): f for f in (_scan_document if is_document else scan_payload)(whole, where)}
    for value in dict.fromkeys(values):
        inside = _from_base64(value)
        if _HARMLESS.fullmatch(value) and not inside:
            continue
        hidden = [f for f in _scan_classes(inside, where) if f.severity >= Severity.MEDIUM] if inside else []
        found = _scan_classes(value, where) + hidden
        for f in found + _ask_model(value, where, found) if ml else found:
            known = best.get((f.category, f.technique))
            if known is None or f.severity > known.severity:
                best[(f.category, f.technique)] = f
    return list(best.values())


def scan_target(target: str, where: str = "path", ignore: "Optional[IgnoreList]" = None,
                ml: bool = False) -> List[Finding]:
    """Scan a request target: the whole of it and each query parameter."""
    found = _with_fields(target, _query_values(target.partition("?")[2]), where, ml)
    if not ignore or not found:
        return found
    from .exceptions import target_without
    return ignore.keep(found, target, lambda names: scan_target(target_without(target, names), where, ml=ml))


def _scan_body(body: str, ml: bool = False) -> List[Finding]:
    return _with_fields(body, _body_values(body), "body", ml)


def _scan_headers(headers: dict) -> List[Finding]:
    out: List[Finding] = []
    full = {"user-agent", "referer", "cookie", "x-forwarded-for"}
    for key, val in headers.items():
        if not val:
            continue
        key, val = _text(key), _text(val)       # ASGI servers pass bytes
        if key.lower() in full:
            out += scan_payload(val, where=key)
        elif _FILENAME_HEADER.fullmatch(key):
            out += scan_payload(f'filename="{val}"', where=key)
        else:
            out += _scan_classes(val, key, "jndi")
            if "<" in val or ".." in val or "%" in val:     # few ordinary headers have these
                out += [f for c in ("xss", "traversal") for f in _scan_classes(val, key, c) if f.severity >= Severity.HIGH]
    return out


def scan_request(
    method: str,
    path: str,
    headers: Optional[dict] = None,
    body: Optional[str] = None,
    ignore: "Optional[IgnoreList]" = None,
    ml: bool = False,
) -> List[Finding]:
    """
    Convenience wrapper that scans a whole request: the path+query string, the
    body, and a few headers attackers abuse (User-Agent, Referer, Cookie,
    X-Forwarded-For). X-Filename is treated as the name of an upload. Every other
    header is checked for JNDI lookups, since those fire from any logged header, and for script tags and paths that leave a directory. Returns findings, highest severity first.

    *ignore* leaves out known harmless hits, see :mod:`sentineld.exceptions`. *ml* also asks the
    trained model about each query, form and JSON value, see :mod:`sentineld.ml`.
    """
    target = _text(path)
    findings = scan_target(target, "path", ignore, ml)
    if body:
        text = _text(body)
        found = _scan_body(text, ml)
        if ignore and found:
            from .exceptions import body_without
            found = ignore.keep(found, target, lambda names: _scan_body(body_without(text, names), ml))
        findings += found
    in_headers = _scan_headers(headers or {})
    findings += ignore.keep(in_headers, target) if ignore else in_headers
    findings.sort(key=lambda f: f.severity, reverse=True)
    return findings
