"""
What a server gives away in a response body that you supply.

    sentineld response page.html
    curl -s https://your.site/broken | sentineld response -

An error page can show more than it should: the database's own words, the files and
lines of a stack trace, the source of the page itself. This module recognises such
output in text you already have; it requests nothing.

A page that explains errors quotes the same words. What stands in a code sample
(``<code>``, highlighted ``<pre>``, Markdown fences and backticks) is therefore LOW,
except for a private key, which is a leak wherever it stands.
"""

from __future__ import annotations

import html
import re
from bisect import bisect_right
from typing import Iterator, List, Tuple, Union

from .signatures import _LONG_ENTITY, Finding, Severity, _body_values

# As for the request signatures: gaps are bounded and every pattern stays linear.
# These match program output, so they are case-sensitive unless marked otherwise.
_ROOT = r"(?:/|[A-Za-z]:\\)"                     # an absolute path on the server
_START = r"(?<![^\s\"'(>=])"                     # where a word starts

_DB_ERROR = [
    r"\bSQLSTATE\[\w{5}\]|\bSQLCODE[=:]\s?-\d{2,5}\b",
    r"\bcorresponds to your (?:MySQL|MariaDB) server version\b",
    r"\bORA-\d{5}: \S",
    r"\bERROR:\s{1,3}[^\n]{1,200}\n\s{0,8}LINE \d{1,6}: ",                         # PostgreSQL
    r"\bPG::[A-Z]\w{2,40}: |\bpsycopg2?\.(?:errors\.[A-Z]|[A-Z]\w{2,30}Error\b)",
    r"\b(?:sqlite3|MySQLdb|pymysql(?:\.err)?|mysql\.connector\.errors|cx_Oracle|oracledb|pyodbc)\.\w{0,30}Error: ",
    r"\bSQLITE_[A-Z]{4,20}: ",
    r"\[Microsoft\]\s?\[[^\]\n]{1,60}\]\s?\[SQL Server\]|\bMsg \d{1,6}, Level \d{1,2}, State \d{1,3}\b",
    r"\bquotation mark [a-z]{5,6} the character string '|\bIncorrect syntax near (?:'|the keyword ')",
    r"\b(?:System|Microsoft)\.Data\.\w{2,30}\.\w{2,30}Exception\b",
    r"\b(?:java\.sql|com\.mysql(?:\.\w{1,20}){1,5}|org\.postgresql\.util|oracle\.jdbc|org\.h2\.jdbc)\.\w{2,60}Exception: ",
    r"\bWarning(?:</b>)?:\s{1,3}(?:mysqli?|pg|sqlite3?|oci|odbc|mssql|sqlsrv)_\w{2,30}\(\)",
    r"\bE11000 duplicate key error collection: |\bMongo(?:Server|Network|Write|Bulk\w{1,10})?Error: ",
]

_STACK_TRACE = [
    r"\bTraceback \(most recent call last\):\s{1,20}File \"",                      # Python
    # Java, Kotlin, Scala: at org.example.Shop.find(Shop.java:12)
    r"\bat (?:[\w.@-]{1,60}/{1,2}){0,2}[\w$]{1,60}(?:\.[\w$<>]{1,80}){1,12}\((?:[\w$-]{1,80}\.(?:java|kt|scala|groovy|clj):\d{1,6}"
    r"|Native Method|Unknown Source)\)",
    # .NET
    r"\bat [\w.`<>\[\],+]{3,200}\([^()\n]{0,300}\) in " + _ROOT + r"[^\n:]{1,200}:line \d",
    r"\[\w{3,60}Exception \(0x[0-9a-fA-F]{8}\)\]: ",
    # PHP, with and without html_errors
    r"\b(?:Warning|Notice|Deprecated|(?:Fatal|Parse|Recoverable fatal) error)(?:</b>)?:\s[^\n]{1,400}? in (?:<b>)?" + _ROOT
    + r"[^\s<>]{1,200}(?:</b>)? on line (?:<b>)?\d",
    r"#0 " + _ROOT + r"[^\s()]{1,200}\(\d{1,6}\): ",
    # Node.js. Traces of scripts in the browser name a URL instead of a path.
    r"\bat (?:async )?(?:[\w$.<>\[\]]{1,80} (?:\[as [\w$.]{1,40}\] )?)?\(?(?:file://)?"
    r"(?:node:[\w/]{1,60}|" + _ROOT + r"[^\s():]{1,200}\.[cm]?[jt]sx?):\d{1,7}:\d{1,6}\b",
    _START + _ROOT + r"[^\s:]{1,200}\.(?:rb|erb|ru|rake):\d{1,6}:in [`'][^'\n]{1,100}'",     # Ruby
    r"\bgoroutine \d{1,9} \[[a-zA-Z][^\]\n]{1,60}\]:\s",                                        # Go
    r" at " + _ROOT + r"[^\s]{1,200}\.(?:pl|pm|cgi|t) line \d{1,6}\.",                        # Perl
    r"\bthread '[^'\n]{1,60}' (?:\(\d{1,9}\) )?panicked at \S",                               # Rust
]

_DEBUG_PAGE = [
    r"<title>[^<\n]{0,300}// Werkzeug Debugger</title>",
    r"because you have <code>DEBUG = True</code>",                                 # Django
    r"<title>Action Controller: Exception caught</title>",                         # Rails
    r"<title>(?:PHP [\w.+~-]{3,40} - )?phpinfo\(\)</title>",
    r"<title>Whoops! There was an error\.?</title>|\bwindow\.ignite\(\{",          # PHP: Whoops, Laravel
]

_LISTING = [
    r"(?i:<title>\s?(?:index of|directory listing for|listing directory) \[?/)",
    r"(?i:<a href=\"[^\"\n]{0,300}\">\[to parent directory\]</a>)",                # IIS
    r"<ListBucketResult\b[^<>]{0,200}>",                                           # S3 and compatible stores
]

_SOURCE_START = [
    r"\A\s{0,50}<\?(?:php\s|=)|\A\s{0,50}(?i:<%@\s?(?:page|language|webhandler|webservice|control)\b)",
    r"\A#!\s?/[\w./-]{1,60}[/ ](?:python|perl|php|ruby|node)[\d.]{0,5}\b",
]
_SOURCE = [
    r"<\?php\s|<\?=\s?\$",
    r"(?i:<%@\s?(?:page|language|taglib|master)\s[^<>%]{1,200}%>)",
]
# A shell script is often meant to be downloaded.
_SHELL_START = [r"\A#!\s?/[\w./-]{1,60}[/ ](?:ba|da|z|k)?sh\b"]

# (technique, patterns, severity, on the page as it was sent, quoted code is LOW, description)
_LEAKS = [
    (name, re.compile("|".join(patterns)), severity, raw, quotable, description)
    for name, patterns, severity, raw, quotable, description in [
        ("source_code", _SOURCE_START, Severity.HIGH, True, False, "Server-side source code served as text."),
        ("source_code", _SOURCE, Severity.MEDIUM, True, True, "Server-side code left in the page."),
        ("source_code", _SHELL_START, Severity.LOW, True, False, "Shell script served as text."),
        ("debug_page", _DEBUG_PAGE, Severity.HIGH, True, True, "Debug page of a web framework or phpinfo()."),
        ("db_error", _DB_ERROR, Severity.MEDIUM, False, True, "Error message of a database."),
        ("stack_trace", _STACK_TRACE, Severity.MEDIUM, False, True, "Stack trace or error with a server path."),
        ("directory_listing", _LISTING, Severity.MEDIUM, True, True, "Directory listing."),
    ]
]


# --------------------------------------------------------------------------- #
# Code samples
# --------------------------------------------------------------------------- #

_SAMPLE = re.compile(r"(?P<fence>```|~~~)|(?P<code><(?P<tag>code|samp|kbd)\b[^<>]{0,300}>)"
                     r"|(?P<pre><(?:pre|div)\b[^<>]{0,200}(?:highlight|language-|lang-|brush:)[^<>]{0,200}>)"
                     r"|(?P<tick>`)(?=[^`\n])", re.IGNORECASE)


def _samples(text: str) -> List[Tuple[int, int]]:
    """Where the code samples of a page start and end, in order and without overlap."""
    out: List[Tuple[int, int]] = []
    lowered = text.lower()
    if len(lowered) != len(text):               # a few letters grow when lowered
        lowered = text
    unclosed = set()
    pos = 0
    while True:
        m = _SAMPLE.search(text, pos)
        if not m:
            return out
        pos = m.end()
        if m["tick"]:
            line_end = text.find("\n", pos)
            end = text.find("`", pos, line_end if line_end >= 0 else len(text))
            closer = "`"
            if end < 0:                         # nothing more to find on this line
                pos = line_end if line_end >= 0 else len(text)
                continue
        else:
            closer = m["fence"] or (f"</{m['tag'].lower()}>" if m["code"] else "</pre>")
            end = -1 if closer in unclosed else lowered.find(closer, pos)
            if end < 0:
                unclosed.add(closer)            # do not look for it again
                continue
        out.append((m.start(), end))
        pos = end + len(closer)


def _first(rx, text: str, samples: List[Tuple[int, int]]):
    """(match, whether it is in a code sample), preferring one that is not."""
    quoted = None
    for m in rx.finditer(text):
        i = bisect_right(samples, (m.start(), len(text))) - 1
        if i < 0 or m.start() >= samples[i][1]:
            return m, False
        quoted = quoted or m
    return quoted, True


# --------------------------------------------------------------------------- #
# Private keys
# --------------------------------------------------------------------------- #

_KEY_HEAD = re.compile(r"-----BEGIN (?P<kind>(?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?)PRIVATE KEY(?: BLOCK)?-----"
                       r"|^PuTTY-User-Key-File-\d: [\w-]{1,40}", re.MULTILINE)
_KEY_HEADER_LINE = re.compile(r"^[ \t]{0,20}[A-Z][\w-]{1,30}: ?.{0,200}$", re.MULTILINE)
_KEY_DATA = re.compile(r"\s{0,20}(?:[A-Za-z0-9+/]{16,}=*\s{0,20}){1,12}")


def _private_keys(text: str) -> Iterator[Finding]:
    """A key counts when its data follows. A mention of the header line alone does not."""
    for m in _KEY_HEAD.finditer(text):
        after = re.sub(r"\\[nr]|<br ?/?>", "\n", text[m.end():m.end() + 900])
        encrypted = m["kind"] == "ENCRYPTED " or "ENCRYPTED" in after or "aes256-cbc" in after
        data = _KEY_DATA.match(_KEY_HEADER_LINE.sub("", after))
        if data and len(data.group().strip()) >= 60:
            yield Finding("leak", "private_key", Severity.HIGH if encrypted else Severity.CRITICAL,
                          "Private key" + (", protected by a passphrase." if encrypted else "."), "response",
                          m.group())                # never the key itself
            return


# --------------------------------------------------------------------------- #

def _body(data: Union[str, bytes]) -> str:
    if isinstance(data, (bytes, bytearray)):
        if data[:2] == b"\x1f\x8b":
            raise ValueError("the response is compressed (gzip); decompress it first")
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            data = data.decode("utf-16", "replace")
        else:
            data = data.decode("utf-8-sig", "replace")
    text = data.replace("\r\n", "\n")
    if re.match(r"HTTP/\d(?:\.\d)? \d{3}", text):   # saved together with its headers
        text = text.partition("\n\n")[2]
    return text


def scan_response(body: Union[str, bytes]) -> List[Finding]:
    """
    Report what a response body gives away, highest severity first. Each technique is
    reported once. HTML, plain text and JSON are read; ``evidence`` is the matching text,
    or for a private key only its first line.
    """
    page = _body(body)
    values = _body_values(page) if page.lstrip()[:1] in ("{", "[") else []
    if values:
        page = "\n".join(reversed(values))          # as the program wrote it, without \n and \"
    shown = html.unescape(_LONG_ENTITY.sub("\ufffd", page)) if "&" in page else page
    texts = {True: (page, _samples(page))}
    texts[False] = texts[True] if shown is page else (shown, _samples(shown))

    found = {f.technique: f for f in _private_keys(shown)}
    for technique, rx, severity, raw, quotable, description in _LEAKS:
        text, samples = texts[raw]
        m, quoted = _first(rx, text, samples if quotable else [])
        if m is None:
            continue
        if quoted:
            severity, description = Severity.LOW, description + " In a code sample, so perhaps only an example."
        if technique not in found or found[technique].severity < severity:
            evidence = " ".join(m.group().split())[:120]
            found[technique] = Finding("leak", technique, severity, description, "response", evidence)
    return sorted(found.values(), key=lambda f: f.severity, reverse=True)
