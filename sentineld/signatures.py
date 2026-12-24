"""
Signature engine — detect malicious web payloads and the evasion tricks that
automated mutators apply to slip past a WAF.

This module is purely a *detector*. It never produces attack strings; it takes
request data you already received and tells you whether it looks hostile and
which technique was used.

Detection pipeline for each input value:

  1. Normalise   : iteratively URL-decode, collapse obfuscating comments and
                   whitespace, and lower-case, so an obfuscated payload is
                   compared on the same footing as a plain one.
  2. Evasion     : flag the obfuscation itself (double-encoding, versioned
                   SQL comments, null bytes, mixed-case keywords, ...), because
                   benign traffic almost never needs it.
  3. Attack class: match normalised text against SQLi / XSS / command-injection
                   / path-traversal / SSTI signatures.

Each hit is returned as a :class:`Finding`.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from enum import IntEnum
from typing import List, Optional
from urllib.parse import unquote, unquote_plus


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

    category: str          # "evasion", "sqli", "xss", "cmdi", "traversal", "ssti"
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
    for _ in range(_MAX_DECODE_ROUNDS):
        dec = unquote(cur)
        if dec == cur:
            break
        layers += 1
        cur = dec
    return layers


def _decode_and_fold(raw: str) -> str:
    """Fully URL-decode then apply Unicode compatibility folding + lower-case.
    (Full-width 'ＳＥＬＥＣＴ' -> 'select', double-encoding peeled off.)"""
    cur = raw
    for _ in range(_MAX_DECODE_ROUNDS):
        dec = unquote_plus(cur)
        if dec == cur:
            break
        cur = dec
    cur = unicodedata.normalize("NFKC", cur)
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


def _norm_forms(raw: str):
    """
    Return the normalised forms a signature should be matched against:

      - spaced  : versioned comments -> ' keyword ', plain comments -> '' then
                  whitespace collapsed (the main form).
      - stripped: ALL comments removed entirely, so keyword-splitting with a
                  plain comment between complete keywords (UNION/**/SELECT) still
                  reduces to an adjacent match the spaced form may have spaced out.

    Matching against both avoids a single trick defeating detection.
    """
    folded = _decode_and_fold(raw)
    # spaced: comments become a space -> separates two complete keywords
    #         (UNION/**/SELECT -> "union select").
    spaced = _ANY_WS.sub(" ", _replace_comments(folded, " ", " "))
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
    for tok in _ALPHA_TOKEN.findall(raw):
        if tok.lower() in _CASE_KEYWORDS:
            has_upper = any(c.isupper() for c in tok)
            has_lower = any(c.islower() for c in tok)
            if has_upper and has_lower and not tok.istitle():
                return True
    return False


def _scan_evasion(raw: str, where: str) -> List[Finding]:
    out: List[Finding] = []

    layers = _count_encoding_layers(raw)
    if layers >= 2:
        out.append(Finding(
            "evasion", "multi_layer_url_encoding", Severity.HIGH,
            f"Value is URL-encoded {layers} times — a classic WAF-bypass trick.",
            where, raw[:120], tags=["waf-bypass"],
        ))

    if re.search(r"/\*!\d*", raw):
        out.append(Finding(
            "evasion", "versioned_sql_comment", Severity.HIGH,
            "MySQL versioned comment /*!...*/ used to smuggle keywords past filters.",
            where, raw[:120], tags=["waf-bypass", "sqli"],
        ))
    elif 0 <= raw.find("/*") <= raw.rfind("*/") - 2:
        out.append(Finding(
            "evasion", "inline_sql_comment", Severity.MEDIUM,
            "Inline /* */ comment used to break up keywords.",
            where, raw[:120], tags=["waf-bypass", "sqli"],
        ))

    if "%00" in raw.lower() or "\x00" in raw:
        out.append(Finding(
            "evasion", "null_byte", Severity.HIGH,
            "Null byte present — used to truncate values and bypass checks.",
            where, raw[:120], tags=["waf-bypass"],
        ))

    # whitespace-control obfuscation inside an otherwise printable value
    if re.search(r"%0[9abcd]", raw.lower()) or _WS_RUN.search(raw):
        out.append(Finding(
            "evasion", "whitespace_obfuscation", Severity.LOW,
            "Encoded tab/newline whitespace used to split tokens.",
            where, raw[:120], tags=["waf-bypass"],
        ))

    if re.search(r"0x[0-9a-f]{4,}", raw.lower()) or re.search(r"\\u00[0-9a-f]{2}", raw.lower()):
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


# (technique, matcher with .search(), severity, description)
_SQLI = [
    ("boolean_tautology",
     re.compile(r"(?:'|\")?\s*or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"), Severity.HIGH,
     "Boolean tautology (OR 1=1) — authentication/logic bypass."),
    ("union_select",
     re.compile(r"union\s+(?:all\s+)?select\b"), Severity.HIGH,
     "UNION SELECT — data exfiltration via SQL injection."),
    ("stacked_query",
     re.compile(r";\s*(?:drop|insert|update|delete|create|alter)\s"), Severity.CRITICAL,
     "Stacked query attempting a destructive SQL statement."),
    ("sql_comment_terminator",
     re.compile(r"(?:--\s|#)$|(?:--\s)"), Severity.LOW,
     "SQL comment terminator used to cut off the rest of a query."),
    ("sql_functions",
     re.compile(r"\b(?:sleep|benchmark|pg_sleep|load_file|extractvalue|updatexml)\s*\("
                r"|\bwaitfor\s+delay\b"),
     Severity.HIGH,
     "Time-based / out-of-band SQL function (blind SQLi probe)."),
]

_XSS = [
    ("script_tag", re.compile(r"<\s*script[\s>]"), Severity.HIGH,
     "Inline <script> tag."),
    ("event_handler", re.compile(r"\bon(?:error|load|click|mouseover|focus)\s*="), Severity.HIGH,
     "HTML event-handler attribute carrying script."),
    ("js_uri", re.compile(r"javascript\s*:"), Severity.MEDIUM,
     "javascript: URI scheme."),
    ("svg_vector", _Seq(r"<\s*svg[\s>/]", r"\bon\w{2,30}\s*="), Severity.HIGH,
     "SVG-based XSS vector."),
    ("img_onerror", re.compile(r"<\s*img[^<>]+onerror\s*="), Severity.HIGH,
     "Classic <img onerror=> XSS."),
]

_CMDI = [
    # The lookahead skips ordinary query parameters (&id=5) and locales (; id-ID).
    ("shell_metachars", re.compile(r"[;&|`]\s*(?:ls|cat|id|whoami|wget|curl|nc|bash|sh|powershell)\b(?!\s*=|-)"),
     Severity.CRITICAL, "Shell metacharacter chaining into a command."),
    ("command_substitution", re.compile(r"\$\(|\b`[^`]+`"), Severity.HIGH,
     "Command substitution $(...) / backticks."),
    ("reverse_shell_hint", re.compile(r"/dev/tcp/|bash\s+-i|nc\s+-e|mkfifo"), Severity.CRITICAL,
     "Reverse-shell construction."),
]

_TRAVERSAL = [
    ("dot_dot_slash", re.compile(r"(?:\.\./){2,}|(?:\.\.\\){2,}"), Severity.HIGH,
     "Directory traversal sequence."),
    ("sensitive_file", re.compile(r"/etc/passwd|/etc/shadow|boot\.ini|win\.ini"), Severity.HIGH,
     "Attempt to read a sensitive system file."),
]

_SSTI = [
    ("template_expr", _Seq(r"\{\{", r"\}\}"), Severity.MEDIUM,
     "Template-expression payload (possible SSTI)."),
    ("template_expr", _Seq(r"\$\{", r"\}"), Severity.MEDIUM,
     "Template-expression payload (possible SSTI)."),
    ("template_expr", _Seq(r"<%=", r"%>"), Severity.MEDIUM,
     "Template-expression payload (possible SSTI)."),
]

_JNDI = [
    ("jndi_lookup",
     re.compile(r"\$\{(?:jndi:|::-|(?:lower|upper):|env:[^{}]{0,60}:-)"),
     Severity.CRITICAL,
     "JNDI lookup expression (Log4Shell-style) — remote class loading."),
]

_CLASSES = [
    ("sqli", _SQLI),
    ("xss", _XSS),
    ("cmdi", _CMDI),
    ("traversal", _TRAVERSAL),
    ("ssti", _SSTI),
    ("jndi", _JNDI),
]


def scan_payload(value: str, where: str = "") -> List[Finding]:
    """
    Inspect a single value (one query param, header, or body field) and return
    all findings. Evasion checks run on the raw value; attack-class checks run
    on the normalised value.
    """
    if value is None:
        return []
    raw = str(value)
    if not raw:
        return []

    findings = _scan_evasion(raw, where)
    return findings + _scan_classes(raw, where, _CLASSES)


def _scan_classes(raw: str, where: str, classes) -> List[Finding]:
    findings: List[Finding] = []
    spaced, stripped = _norm_forms(raw)
    for category, sigs in classes:
        seen = set()
        for technique, rx, sev, desc in sigs:
            if technique in seen:
                continue
            if rx.search(spaced) or rx.search(stripped):
                seen.add(technique)
                findings.append(Finding(
                    category, technique, sev, desc, where, spaced[:120],
                ))
    return findings


def scan_request(
    method: str,
    path: str,
    headers: Optional[dict] = None,
    body: Optional[str] = None,
) -> List[Finding]:
    """
    Convenience wrapper that scans a whole request: the path+query string, the
    body, and a few headers attackers abuse (User-Agent, Referer, Cookie,
    X-Forwarded-For). Every other header is checked for JNDI lookups only, since
    those fire from any logged header. Returns findings, highest severity first.
    """
    findings: List[Finding] = []
    findings += scan_payload(path, where="path")
    if body:
        findings += scan_payload(body, where="body")
    if headers:
        full = {"user-agent", "referer", "cookie", "x-forwarded-for"}
        for key, val in headers.items():
            if not val:
                continue
            if key.lower() in full:
                findings += scan_payload(val, where=key)
            else:
                findings += _scan_classes(str(val), key, [("jndi", _JNDI)])
    findings.sort(key=lambda f: f.severity, reverse=True)
    return findings
