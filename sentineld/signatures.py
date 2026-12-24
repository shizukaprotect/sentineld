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
# MySQL versioned comment: /*!50000 KEYWORD */ — the DB executes KEYWORD, so the
# content is kept during normalisation (only the delimiters are dropped).
_SQL_VERSIONED = re.compile(r"/\*!\d*(.*?)\*/", re.DOTALL)
# Plain inline comment: /* ... */ — used to split a keyword (un/**/ion).
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
# runs of obfuscating whitespace controls
_WS_RUN = re.compile(r"[\t\n\r\f\v\x00]+")


def _count_encoding_layers(raw: str) -> int:
    """How many URL-decode passes change the string (= encoding depth)."""
    layers = 0
    cur = raw
    for _ in range(_MAX_DECODE_ROUNDS):
        dec = unquote_plus(cur)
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
    cur = _SQL_VERSIONED.sub(r" \1 ", cur)   # keep executed keyword, add boundaries
    cur = _SQL_COMMENT.sub("", cur)          # un/**/ion -> union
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
    spaced = _WS_RUN.sub(" ", _SQL_COMMENT.sub(" ", _SQL_VERSIONED.sub(r" \1 ", folded)))
    # stripped: comments removed entirely -> rejoins a split keyword
    #           (un/**/ion -> "union", <sc/**/ript> -> "<script>").
    stripped = _WS_RUN.sub(" ", _SQL_COMMENT.sub("", _SQL_VERSIONED.sub(r"\1", folded)))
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
    elif _SQL_COMMENT.search(raw):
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

# (technique, compiled regex, severity, description)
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
     re.compile(r"\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay|load_file|extractvalue|updatexml)\s*\("),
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
    ("svg_vector", re.compile(r"<\s*svg[\s>].*on\w+\s*=", re.DOTALL), Severity.HIGH,
     "SVG-based XSS vector."),
    ("img_onerror", re.compile(r"<\s*img[^>]+onerror\s*="), Severity.HIGH,
     "Classic <img onerror=> XSS."),
]

_CMDI = [
    ("shell_metachars", re.compile(r"[;&|`]\s*(?:ls|cat|id|whoami|wget|curl|nc|bash|sh|powershell)\b"),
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
    ("template_expr", re.compile(r"\{\{.*?\}\}|\$\{.*?\}|<%=.*?%>", re.DOTALL), Severity.MEDIUM,
     "Template-expression payload (possible SSTI)."),
]

_CLASSES = [
    ("sqli", _SQLI),
    ("xss", _XSS),
    ("cmdi", _CMDI),
    ("traversal", _TRAVERSAL),
    ("ssti", _SSTI),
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
    spaced, stripped = _norm_forms(raw)

    for category, sigs in _CLASSES:
        for technique, rx, sev, desc in sigs:
            m = rx.search(spaced) or rx.search(stripped)
            if m:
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
    X-Forwarded-For). Returns findings sorted by severity, highest first.
    """
    findings: List[Finding] = []
    findings += scan_payload(path, where="path")
    if body:
        findings += scan_payload(body, where="body")
    if headers:
        for h in ("user-agent", "referer", "cookie", "x-forwarded-for"):
            for key, val in headers.items():
                if key.lower() == h and val:
                    findings += scan_payload(val, where=key)
    findings.sort(key=lambda f: f.severity, reverse=True)
    return findings
