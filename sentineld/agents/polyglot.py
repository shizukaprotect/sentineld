"""JavaScript/TypeScript, PHP and shell: tolerant lexing plus light taint tracking.

Nothing here is a full parser. A file becomes a flat token list in which comments
are gone, strings are opaque and brackets know their partner. One forward walk then
follows request input through assignments, inside one file, to dangerous calls.
web_flow.py uses the same walk to follow it through calls into other files.

Scanned files are untrusted, so all of this is iterative or depth-limited, never
raises on malformed input, and does an amount of work proportional to the file size.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Set, Tuple

from ..signatures import Severity
from .base import Agent, AgentContext, AgentFinding, AgentOutput, SourceFile

H, M, L, C = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.CRITICAL


class _Rule(NamedTuple):
    dynamic: Severity       # the value is merely not a constant
    confirmed: Severity     # request input was followed to it
    message: str
    confirmed_message: str
    fix: str
    cwe: str


_RULES: Dict[str, _Rule] = {
    "JS-EVAL": _Rule(H, C, "Dynamic code execution.", "Request input is executed as code.",
                     "Parse data with JSON.parse; dispatch through an object.", "CWE-95"),
    "JS-HTML": _Rule(M, H, "HTML written without escaping.", "Request input is written as HTML without escaping.",
                     "Use textContent, or sanitise first.", "CWE-79"),
    "JS-SHELL": _Rule(H, C, "Shell command built from variables.", "Request input reaches a shell command.",
                      "Use execFile/spawn with an argument array.", "CWE-78"),
    "JS-SQLI": _Rule(H, C, "SQL statement assembled from variables.", "Request input placed in an SQL string.",
                     "Use bound parameters.", "CWE-89"),
    "JS-TLS": _Rule(H, H, "TLS certificate verification is turned off.", "",
                    "Trust a specific CA instead.", "CWE-295"),
    "JS-REDIRECT": _Rule(M, M, "", "Request input chooses where the browser is redirected.",
                         "Redirect to a fixed list of targets, or to a path on this site.", "CWE-601"),
    "JS-PATH": _Rule(H, H, "", "Request input is used as a file path.",
                     "Use path.basename, or resolve the path and check it stays in the folder.", "CWE-22"),
    "JS-PROTO": _Rule(M, M, "", "Request input can write to Object.prototype.",
                      "Reject __proto__, constructor and prototype as keys, or use a Map.", "CWE-1321"),
    "JS-SSRF": _Rule(H, H, "", "Request input chooses the address the server connects to.",
                     "Pick the host from a fixed list; never take it from the request.", "CWE-918"),
    "PHP-EXEC": _Rule(C, C, "", "Request input reaches code or command execution.",
                      "Never pass request input to these functions.", "CWE-78"),
    "PHP-INCLUDE": _Rule(C, C, "", "Request input selects an included file.",
                         "Map input to a fixed list of files.", "CWE-98"),
    "PHP-UNSERIALIZE": _Rule(H, H, "", "Request input is unserialised.", "Use json_decode.", "CWE-502"),
    "PHP-SQLI": _Rule(H, H, "Request input placed in an SQL string.", "Request input placed in an SQL string.", "Use prepared statements.", "CWE-89"),
    "PHP-XSS": _Rule(M, H, "Request input is put into HTML without escaping.", "Request input is printed without escaping.",
                     "Wrap it in htmlspecialchars($value, ENT_QUOTES).", "CWE-79"),
    "PHP-UPLOAD": _Rule(H, H, "", "Uploaded file is stored under the name the client sent.",
                        "Generate the name, and allow only a fixed list of extensions.", "CWE-434"),
    "PHP-SSRF": _Rule(H, H, "", "Request input chooses the address or file the server opens.",
                      "Pick the address from a fixed list; never take it from the request.", "CWE-918"),
    "PHP-PATH": _Rule(H, H, "", "Request input is used as a file path.",
                      "Use basename(), or realpath() and check it stays in the folder.", "CWE-22"),
    "PHP-REDIRECT": _Rule(M, M, "", "Request input chooses where the browser is redirected.",
                          "Redirect to a fixed list of targets, or to a path on this site.", "CWE-601"),
    "PHP-TLS": _Rule(H, H, "TLS certificate verification is turned off.", "",
                     "Remove the option; set CURLOPT_CAINFO for private certificates.", "CWE-295"),
    "SH-PIPE": _Rule(H, H, "Downloads a script and runs it unchecked.", "",
                     "Download, verify a checksum, then run.", "CWE-494"),
    "SH-CHMOD": _Rule(M, M, "World-writable permissions.", "", "Grant the narrowest mode that works.", "CWE-732"),
    "SH-EVAL": _Rule(L, H, "A function argument is run as shell code.", "A script argument or input is run as shell code.",
                     'Run it as a command, "$@", or quote it with printf %q.', "CWE-78"),
}


# --------------------------------------------------------------------------- #
# Lexers
# --------------------------------------------------------------------------- #
# Token kinds: i identifier, v PHP variable, s string, n number, r regex,
# o operator, ( any opener, ) any closer. Interpolated strings and JSX elements
# are bracket groups, so skipping a group skips them whole.

class _Lexer:
    """Token lists shared by the JavaScript and PHP lexers."""

    def __init__(self, src: str):
        self.src = src
        self.reset()

    def reset(self) -> None:
        self.pos = 0
        self.kind: List[str] = []
        self.text: List[str] = []
        self.at: List[int] = []         # offset in the source
        self.mate: List[int] = []       # opener <-> closer
        self.stack: List[List[Any]] = []        # [mode, opener index, extra]
        self._absent: Dict[str, int] = {}

    def add(self, kind: str, text: str, pos: int) -> None:
        self.kind.append(kind)
        self.text.append(text)
        self.at.append(pos)
        self.mate.append(-1)

    def push(self, mode: str, text: str, pos: int, extra: Any = None) -> None:
        self.stack.append([mode, len(self.kind), extra])
        self.add("(", text, pos)

    def pop(self, text: str, pos: int) -> None:
        opener = self.stack.pop()[1]
        self.mate[opener] = len(self.kind)
        self.add(")", text, pos)
        self.mate[-1] = opener

    def find(self, needle: str, pos: int) -> int:
        """str.find that remembers a miss, so repeated misses stay linear."""
        if pos >= self._absent.get(needle, len(self.src) + 1):
            return -1
        found = self.src.find(needle, pos)
        if found < 0:
            self._absent[needle] = pos
        return found

    def close(self, char: str, pos: int) -> None:
        """A closing bracket in code; stray ones are dropped."""
        want = {")": "(", "]": "[", "}": "{"}[char]
        stack = self.stack
        while stack and stack[-1][0] != want:
            deeper = stack[-1][0] in "([" and (
                char == "}" or (len(stack) > 1 and stack[-2][0] == want))
            if not deeper:
                return
            self.pop(char, pos)
        if stack:
            self.pop(char, pos)

    def finish(self) -> None:
        end = len(self.kind)
        for _, opener, _ in self.stack:
            self.mate[opener] = end

    def step(self) -> None:
        raise NotImplementedError

    def scan(self) -> None:
        size = len(self.src)
        while self.pos < size:
            before = self.pos
            self.step()
            if self.pos <= before:
                self.pos = before + 1
        self.finish()


_JS_TOKEN = re.compile(r"""(?sx)
    (?P<space>\s+)
  | (?P<word>[#]?(?:[^\W\d]|\$)[\w$]*)
  | (?P<num>\d[\w.]*)
  | (?P<quote>["'`])
  | (?P<comment>/[/*])
  | (?P<bracket>[()\[\]{}])
  | (?P<slash>/=?)
  | (?P<less><(?![=<]))
  | (?P<op>=>|===|!==|==|!=|<<=|<=|<<|>>>=|>>=|>=|&&=|\|\|=|\?\?=|&&|\|\||\?\?|\?\.(?!\d)
        |\.\.\.|\*\*=|\*\*|\+\+|--|[-+*%&|^]=|.)
""")
_JS_STRING = {q: re.compile(rf"(?s)[^{q}\\\n]*(?:\\.[^{q}\\\n]*)*") for q in "\"'"}
_JS_CHUNK = re.compile(r"(?s)[^`\\$]*(?:(?:\\.|\$(?!\{))[^`\\$]*)*")
_JS_REGEX = re.compile(r"/(?![*/])(?:[^/\\\[\n]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n])*\])+/[a-z]*")
_JSX_START = re.compile(r"<(?:>|[A-Za-z_$][\w$.:-]*(?!\s*(?:,|extends\b)|[\w$.:-]))")
_CLOSERS = {"<": ">", "(": ")", "{": "}", "[": "]"}
# What a list of type arguments can hold, up to the next bracket.
_TYPE_PART = re.compile(r"""(?:[^<>(){}\[\]"'`=&|]|=>|[&|](?![&|])|"[^"\n]{0,80}"|'[^'\n]{0,80}')*""")
_TAG_TOKEN = re.compile(r"(?s)\s+|//[^\n]*|/\*|/>|>|[\"'{]|[^\s\"'{>/]+|/")
# After these words an expression starts, so "/" begins a regex and "<" an element.
_JS_BEFORE_EXPR = frozenset("return typeof case in of delete void throw new else do await yield instanceof default".split())


class _JsLexer(_Lexer):
    def __init__(self, src: str, jsx: bool = True, typescript: bool = False):
        self.jsx, self.typescript = jsx, typescript
        self.stray: Set[int] = set()        # backticks that never close
        super().__init__(src)

    def reset(self) -> None:
        super().reset()
        self.no_regex_before = 0
        self.type_steps = len(self.src) // 4 + 1000     # for telling a<b>(c) from comparisons
        if self.src.startswith("#!"):
            self.pos = (self.src + "\n").index("\n")

    def lex(self) -> "_JsLexer":
        """Scan; when a guess about JSX or a template runs to the end, scan again without it."""
        for _ in range(4):
            self.scan()
            wrong = next((e for e in self.stack if e[0] in ("tag", "kids", "`")), None)
            if wrong is None:
                break
            if wrong[0] == "`":
                self.stray.add(self.at[wrong[1]])
            else:
                self.jsx = False
            self.reset()
        else:
            self.scan()
        return self

    def step(self) -> None:
        mode = self.stack[-1][0] if self.stack else ""
        if mode == "`":
            self._template()
        elif mode == "tag":
            self._tag()
        elif mode == "kids":
            self._children()
        else:
            self._code()

    def _expects_value(self) -> bool:
        if not self.kind:
            return True
        kind, text = self.kind[-1], self.text[-1]
        if kind == "i":
            return text in _JS_BEFORE_EXPR
        if kind == ")":
            opener = self.mate[-1]
            return text == ")" and opener > 0 and self.text[opener - 1] in ("if", "while", "for", "with")
        return kind == "(" or (kind == "o" and text not in ("++", "--"))

    def _code(self) -> None:
        start = self.pos
        m = _JS_TOKEN.match(self.src, start)
        if m is None:
            return
        self.pos = m.end()
        group, text = m.lastgroup, m[0]
        if group == "space":
            return
        if group == "word":
            self.add("i", text, start)
        elif group == "op":
            self.add("o", text, start)
        elif group == "num":
            self.add("n", text, start)
        elif group == "bracket":
            if text in "([{":
                self.push(text, text, start)
            else:
                self.close(text, start)
        elif group == "quote":
            self._quote(text, start)
        elif group == "comment":
            self._comment(text, start)
        elif group == "slash":
            self._slash(text, start)
        else:
            self._less(start)

    def _quote(self, quote: str, start: int) -> None:
        if quote == "`":
            if start not in self.stray:
                self.push("`", "`", start)
            return
        m = _JS_STRING[quote].match(self.src, self.pos)
        end = m.end() if m else self.pos
        self.add("s", self.src[self.pos:end], start)
        self.pos = end + 1 if self.src[end:end + 1] == quote else end

    def _comment(self, text: str, start: int) -> None:
        end = self.find("\n", start) if text == "//" else self.find("*/", start + 2)
        self.pos = len(self.src) if end < 0 else end if text == "//" else end + 2

    def _slash(self, text: str, start: int) -> None:
        if start >= self.no_regex_before and self._expects_value():
            m = _JS_REGEX.match(self.src, start)
            if m:
                self.add("r", m[0], start)
                self.pos = m.end()
                return
            end = self.find("\n", start)        # one failed try per line keeps this linear
            self.no_regex_before = len(self.src) if end < 0 else end
        self.add("o", text, start)

    def _less(self, start: int) -> None:
        if self.jsx and self._expects_value():
            m = _JSX_START.match(self.src, start)
            if m:
                self._open_tag(m[0], start)
                return
        if self.typescript and self.kind and self.kind[-1] == "i":
            end = self._type_arguments(start)
            if end and self.src.startswith("(", end):
                self.pos = end
                return
        self.add("o", "<", start)

    def _type_arguments(self, pos: int) -> int:
        """The end of the ``<...>`` at *pos*, or 0 if it does not look like types."""
        expected, limit = "", pos + 2000
        while pos < limit and self.type_steps > 0:
            self.type_steps -= 1
            char = self.src[pos:pos + 1]
            if char in ("<", "(", "{", "["):
                expected += _CLOSERS[char]
            elif not char or char != expected[-1:]:
                return 0
            else:
                expected = expected[:-1]
            pos += 1
            if not expected:
                return pos
            m = _TYPE_PART.match(self.src, pos, limit)
            pos = m.end() if m else pos
        return 0

    def _open_tag(self, text: str, start: int) -> None:
        self.push("kids" if text == "<>" else "tag", "<", start)
        self.pos = start + len(text)
        if text != "<>" and self.src.startswith("<", self.pos):
            self.pos = self._type_arguments(self.pos) or self.pos

    def _tag(self) -> None:
        start = self.pos
        m = _TAG_TOKEN.match(self.src, start)
        text = m[0] if m else self.src[start]
        self.pos = start + len(text)
        if text == "/>":
            self.pop(">", start)
        elif text == ">":
            self.stack[-1][0] = "kids"
        elif text == "{":
            self.push("{", "{", start)
        elif text in ("'", '"'):
            end = self.find(text, self.pos)
            end = len(self.src) if end < 0 else end
            self.add("s", self.src[self.pos:end], start)
            self.pos = end + 1
        elif text == "/*":
            self._comment(text, start)
        elif text.endswith("="):
            self.add("i", text[:-1], start)
            self.add("o", "attr=", start)

    def _children(self) -> None:
        start = self.pos
        char = self.src[start]
        if char == "{":
            self.push("{", "{", start)
            self.pos += 1
        elif char == "<" and self.src.startswith("</", start):
            end = self.find(">", start)
            self.pos = len(self.src) if end < 0 else end + 1
            self.pop(">", start)
        elif char == "<":
            m = _JSX_START.match(self.src, start)
            if m:
                self._open_tag(m[0], start)
        else:
            ends = [e for e in (self.find("<", start), self.find("{", start)) if e >= 0]
            self.pos = min(ends) if ends else len(self.src)

    def _template(self) -> None:
        start = self.pos
        m = _JS_CHUNK.match(self.src, start)
        end = m.end() if m else start
        if end > start:
            self.add("s", self.src[start:end], start)
        if self.src.startswith("${", end):
            self.push("{", "${", end)
            self.pos = end + 2
        else:
            self.pos = end + 1
            if end < len(self.src):
                self.pop("`", end)


_PHP_TOKEN = re.compile(r"""(?sx)
    (?P<space>\s+)
  | (?P<end>\?>\n?)
  | (?P<var>\$[^\W\d]\w*)
  | (?P<word>\\?[^\W\d]\w*(?:\\[^\W\d]\w*)*)
  | (?P<num>\d[\w.]*)
  | (?P<comment>//|/\*|\#(?!\[))
  | (?P<heredoc><<<[ \t]*(?P<hq>["']?)(?P<tag>[^\W\d]\w*)(?P=hq)\r?\n)
  | (?P<quote>["'`])
  | (?P<bracket>[()\[\]{}])
  | (?P<op>\?->|->|::|=>|<=>|===|!==|==|!=|<>|<=|>=|&&|\|\||\?\?=|\?\?|\.\.\.|\*\*=|\*\*|\+\+|--|<<|>>
        |[-+*/%.&|^]=|.)
""")
_PHP_OPEN = re.compile(r"(?i)<\?(?:php\b|=|(?!xml|php))")
_PHP_LINE = re.compile(r"[^\n?]*(?:\?(?!>)[^\n?]*)*")
_PHP_SINGLE = re.compile(r"(?s)[^'\\]*(?:\\.[^'\\]*)*")
_PHP_CHUNK = {q: re.compile(rf"(?s)[^{q}\\${{]*(?:(?:\\.|\$(?![A-Za-z_{{])|\{{(?!\$))[^{q}\\${{]*)*")
              for q in ('"', "`", "")}
_PHP_EMBEDDED = re.compile(r"(\$\w+)(?:(\[)([^\]\s'\"]{1,80}|'[^'\n]{1,80}')\]|(->)([^\W\d]\w*))?")


class _PhpLexer(_Lexer):
    line_words: Optional[Dict[str, List[Tuple[int, int]]]] = None      # first word of each line -> its spans

    def lex(self) -> "_PhpLexer":
        self._html()
        self.scan()
        return self

    def _html(self) -> None:
        m = _PHP_OPEN.search(self.src, self.pos)
        self.pos = m.end() if m else len(self.src)
        if m and m[0] == "<?=":
            self.add("i", "echo", m.start())

    def step(self) -> None:
        if self.stack and self.stack[-1][0] == "string":
            self._string()
            return
        start = self.pos
        m = _PHP_TOKEN.match(self.src, start)
        if m is None:
            return
        self.pos = m.end()
        text = m[0]
        group = "heredoc" if m["heredoc"] else m.lastgroup
        if group == "space":
            return
        if group in ("var", "word", "op", "num"):
            self.add(group[0] if group != "word" else "i", text, start)
        elif group == "bracket":
            if text in "([{":
                self.push(text, text, start)
            else:
                self.close(text, start)
        elif group == "end":
            self.add("o", ";", start)
            self._html()
        elif group == "comment":
            self._comment(text, start)
        elif group == "heredoc":
            self._heredoc(m)
        else:
            self._quote(text, start)

    def _comment(self, text: str, start: int) -> None:
        if text == "/*":
            end = self.find("*/", start + 2)
            self.pos = len(self.src) if end < 0 else end + 2
            return
        m = _PHP_LINE.match(self.src, self.pos)
        self.pos = m.end() if m else self.pos

    def _quote(self, quote: str, start: int) -> None:
        if quote != "'":
            self.push("string", quote, start, (len(self.src), 0))
            return
        m = _PHP_SINGLE.match(self.src, self.pos)
        end = m.end() if m else self.pos
        self.add("s", self.src[self.pos:end], start)
        self.pos = end + 1

    def _heredoc(self, m) -> None:
        if self.line_words is None:     # indexed once; searching from every heredoc took quadratic time
            index: Dict[str, List[Tuple[int, int]]] = {}
            for w in re.finditer(r"^[ \t]*(\w+)", self.src, re.M):
                index.setdefault(w[1], []).append(w.span())
            self.line_words = index
        ends = self.line_words.get(m["tag"], [])
        at = bisect_left(ends, (self.pos, 0))
        stop, after = ends[at] if at < len(ends) else (len(self.src), len(self.src))
        if m["hq"] == "'":
            self.add("s", self.src[self.pos:stop], m.start())
            self.pos = after
        else:
            self.push("string", "<<<", m.start(), (stop, after))

    def _string(self) -> None:
        """One literal chunk of an interpolated string, and what follows it."""
        entry, start = self.stack[-1], self.pos
        (stop, after), quote = entry[2], self.text[entry[1]]
        heredoc = quote == "<<<"
        m = _PHP_CHUNK["" if heredoc else quote].match(self.src, start, max(stop, start))
        end = m.end() if m else start
        if end > start:
            self.add("s", self.src[start:end], start)
        if end >= stop or self.src[end] == quote:
            self.pos = after if heredoc else end + 1
            self.pop(quote, min(end, len(self.src)))
        elif self.src.startswith(("{$", "${"), end):
            self.push("{", "${", end)
            self.pos = end + (1 if self.src[end] == "{" else 2)
        else:
            self._embedded(end)

    def _embedded(self, start: int) -> None:
        m = _PHP_EMBEDDED.match(self.src, start)
        if m is None:                       # a lone backslash or sign at the very end
            self.pos = start + 1
            return
        self.pos = m.end()
        self.add("v", m[1], start)
        if m[2]:
            self.push("[", "[", start)
            self.add("v" if m[3][0] == "$" else "s", m[3].strip("'"), start)
            self.pop("]", start)
        elif m[4]:
            self.add("o", "->", start)
            self.add("i", m[5], start)


# --------------------------------------------------------------------------- #
# Values
# --------------------------------------------------------------------------- #

# Contexts a value can be safe for.
_HTML, _SHELL, _URL, _SQL, _PATH, _CODE = 1, 2, 4, 8, 16, 32
_ALL = 63
_SERVER, _BROWSER, _UPLOAD = 1, 2, 4                # where input came from
_TEXT_LIMIT = 600


class _Val(NamedTuple):
    """What is known about an expression. In ``text``, \\0 stands for an unknown
    part and \\1 for request input."""

    level: int = 0          # 0 no input, 1 an object holding input, 2 input itself
    origin: int = 0
    dyn: bool = False       # not a constant
    built: bool = False     # a string put together from parts
    tclean: int = _ALL      # contexts every input part is escaped for
    dclean: int = _ALL      # the same for every part that is not constant
    text: str = ""
    born: int = -1          # token where the input appears; below -1 it came from another function

    def confirmed(self, context: int, origin: int = _SERVER | _BROWSER | _UPLOAD) -> bool:
        return self.level == 2 and not self.tclean & context and bool(self.origin & origin)

    def loose(self, context: int) -> bool:
        return self.dyn and not self.dclean & context

    def cleaned(self, contexts: int) -> "_Val":
        return self._replace(tclean=self.tclean | contexts, dclean=self.dclean | contexts)


_CONST = _Val()
_UNKNOWN = _Val(dyn=True, dclean=0, text="\0")


def _tainted(origin: int, born: int, clean: int = 0) -> _Val:
    return _Val(2, origin, True, False, clean, clean, "\1", born)


def _merge(values: List[_Val], text: str, built: bool) -> _Val:
    level = origin = 0
    tclean = dclean = _ALL
    dyn, born = False, -1
    for v in values:
        level, origin = max(level, v.level), origin | v.origin
        tclean, dclean = tclean & v.tclean, dclean & v.dclean
        dyn, built = dyn or v.dyn, built or v.built
        if born == -1 or v.confirmed(_ALL):
            born = v.born if v.born != -1 else born
    return _Val(level, origin, dyn, built and dyn, tclean, dclean, text[:_TEXT_LIMIT], born)


def _concat(values: List[_Val]) -> _Val:
    if len(values) == 1:
        return values[0]
    merged = _merge(values, "".join(v.text for v in values), len(values) > 1)
    return merged._replace(level=2) if merged.level else merged


def _either(values: List[_Val]) -> _Val:
    if len(values) == 1:
        return values[0]
    best = max(values, key=lambda v: (v.level and not v.tclean, v.level, v.built, v.dyn), default=_CONST)
    return _merge(values, best.text, False)


_SQL_START = re.compile(
    r"(?is)^[\s(]*(?:with\b.{1,300}?\bselect\b|select\b.+?\bfrom\b|insert\s+(?:ignore\s+)?into\b|replace\s+into\b"
    r"|update\b.+?\bset\b|delete\s+from\b|drop\s+(?:table|database)\b)")
_HOST_OPEN = re.compile(r"(?i)^\s*(?:(?:https?|ftp|wss?):)?(?://[^/?#\0]*)?$|^/$")
_CONSTANT_NAME = re.compile(r"^[A-Z][A-Z0-9_]+$")
_NUMERIC_NAME = re.compile(r"(?:^|[a-z_])(?:[Cc]ount|[Ll]ength|[Ii]ndex|[Ww]idth|[Hh]eight|[Pp]ercent(?:age)?)$")
_ESCAPED_NAME = re.compile(r"(?i)^(?:clean|escaped|saniti[sz]ed|safe|purified)(?:_|html|[A-Z]|ed|$)|(?:inner|outer)HTML$")
_PLACEHOLDERS = re.compile(r"(?i)placeholder|^(?:qs|qmarks|question_?marks|binds)$")


def _picks_host(text: str) -> bool:
    """True if input starts before the host part of a URL is settled."""
    before, found, _ = text.partition("\1")
    return bool(found) and "\0" not in before and bool(_HOST_OPEN.match(before))


# --------------------------------------------------------------------------- #
# The walk shared by JavaScript and PHP
# --------------------------------------------------------------------------- #

class _Frame:
    __slots__ = ("end", "function", "undo", "own", "saved")

    def __init__(self, end: int, function: bool):
        self.end, self.function = end, function
        self.undo: Dict[str, Optional[_Val]] = {}
        self.own: Set[str] = set()
        self.saved: Optional[Tuple[Dict[str, _Val], Dict[str, Set[str]]]] = None


_MAX_FRAMES, _MAX_DEPTH, _MAX_LINE = 64, 25, 2000
_WORK = 10              # steps allowed for each token; real files need fewer than 2
_LOGIC = frozenset(("&&", "||", "??", "and", "or", "?:"))
_COMPARE = frozenset(("==", "===", "!=", "!==", "<", ">", "<=", ">=", "<>", "<=>", "instanceof", "in"))
_ARITHMETIC = frozenset("- * / % ** << >> & | ^ ~".split())
_ASSIGN = frozenset(("=", "+=", ".=", "??=", "||=", "&&="))
# Words that may stand next to an operand inside one expression.
_GLUE = frozenset(
    "return typeof new await yield delete void throw case in of instanceof as satisfies async function class extends "
    "keyof clone echo print include include_once require_once fn static and or xor use implements".split())
_FUNCTION_WORDS = frozenset(("function", "class", "fn", "async"))
_PREFIX_WORDS = frozenset(("await", "new", "clone", "yield", "static"))
_REPLACE_ALLOW = re.compile(r"\[\^[^\]]+\]")


class _Flow:
    """Follows values through one file and reports the ones that reach a sink."""

    member = frozenset((".", "?."))
    words: Dict[str, str] = {}      # word -> method that handles it

    def __init__(self, source: SourceFile, lexer: _Lexer):
        self.source, self.lx = source, lexer
        self.kind, self.text, self.mate = lexer.kind, lexer.text, lexer.mate
        self.size = len(self.kind)
        self.env: Dict[str, _Val] = {}
        self.members: Dict[str, Set[str]] = {}
        self.frames: List[_Frame] = [_Frame(self.size + 1, True)]
        self.bodies: Dict[int, Tuple[int, int]] = {}     # "{" of a function -> parameter list
        self.settled: Dict[int, Set[str]] = {}           # "{" -> variables with a known value inside
        self.typed: Dict[int, int] = {}                  # "=" -> the annotated name it assigns
        self.budget = _WORK * self.size + 20_000
        self.found: Dict[Tuple[str, int], AgentFinding] = {}
        self.used: Set[Tuple[str, int]] = set()          # rule and the input it was reported for
        self.project: Any = None                         # a WebFlow, on the walk through all files
        self.nonempty: Dict[int, str] = {}               # "}" -> variable that has a value in the block, on that walk
        self.returned: Optional[List[Tuple[int, _Val]]] = None      # what the function that is walked returns, and where
        self.included: List[str] = []                    # names of files, \\0 for the unknown parts
        self._starts = [0]
        for line in source.lines:
            self._starts.append(self._starts[-1] + len(line) + 1)

    # -- reporting -- #

    def line(self, token: int) -> int:
        return bisect_right(self._starts, self.lx.at[token]) if 0 <= token < self.size else 0

    def report(self, rule: str, token: int, value: Optional[_Val] = None, reached: bool = True) -> None:
        """Report *rule* at *token*. *value* is the request input behind it, if any;
        *reached* is False when it was only seen on its way."""
        if value and value.born < -1:
            self.project.reached(self, rule, token, value)
        else:
            self._report(rule, token, value, reached)

    def _report(self, rule: str, token: int, value: Optional[_Val], reached: bool) -> None:
        number, spec = self.line(token), _RULES[rule]
        if len(self.source.lines[number - 1]) > _MAX_LINE and value is None:
            return                              # generated code
        if value:
            self.used.add((rule, value.born))
        old = self.found.get((rule, number))
        severity = spec.confirmed if value and reached else spec.dynamic
        if old and (old.severity >= severity or value is None):
            return
        message = spec.confirmed_message if value and reached else spec.message
        entry = self.line(value.born) if value else 0
        if entry and entry != number:
            message += f" It enters on line {entry}."
        self.found[rule, number] = AgentFinding(
            rule, L if self.source.is_test else severity, message, self.source.path, number,
            self.source.line_at(number)[:160], spec.fix, spec.cwe)

    def check(self, rule: str, token: int, value: _Val, context: int, loose: bool = False,
              origin: int = _SERVER | _BROWSER | _UPLOAD) -> bool:
        """Report input that is not safe for *context*, or with *loose* any variable part."""
        if value.confirmed(context, origin):
            self.report(rule, token, value)
            return True
        if loose and value.loose(context):
            self.report(rule, token)
        return False

    # -- walking -- #

    def run(self) -> List[AgentFinding]:
        self.walk(0, self.size)
        return sorted(self.found.values(), key=lambda f: (f.line, f.rule))

    def walk(self, start: int, stop: int) -> None:
        kind, text, words = self.kind, self.text, self.words
        handlers: Dict[str, Callable[[int], None]] = {w: getattr(self, m) for w, m in words.items()}
        for i in range(start, stop):
            while self.frames[-1].end <= i:
                self._leave()
            k = kind[i]
            if k == "i":
                handler = handlers.get(self.fold(text[i]))
                if handler:
                    handler(i)
                elif i + 1 < self.size and text[i + 1] == "(" and kind[i + 1] == "(":
                    self.on_call(i)
                    if self.project:
                        self.project.on_call(self, i)
            elif k == "o":
                if text[i] in _ASSIGN:
                    self.on_assign(i)
                elif self.project and text[i] in ("++", "--"):
                    self.project.on_count(self, i)
            elif k == "(":
                self.on_open(i)

    def fold(self, word: str) -> str:
        return word

    def on_call(self, i: int) -> None:
        raise NotImplementedError

    def on_open(self, i: int) -> None:
        if self.text[i] == "{":
            self._enter(i)

    def on_return(self, i: int) -> None:
        if self.returned is not None and next(f for f in reversed(self.frames) if f.function) is self.frames[0]:
            self.returned.append((i, self.value(i + 1, self.expr_end(i + 1))))

    def on_condition(self, i: int) -> None:
        if i + 1 < self.size and self.text[i + 1] == "(":
            end = min(self.mate[i + 1], self.size)
            self._apply_guards(i + 2, end)
            keys = self._equal_to_literals(i + 2, end) if self.text[end + 1:end + 2] == ["{"] else set()
            if keys:
                self.settled[end + 1] = keys
            if self.project and self.text[end + 1:end + 2] == ["{"]:
                self.nonempty[self.mate[end + 1]] = self._tested(i + 2, end)

    def _tested(self, a: int, b: int) -> str:
        """The variable in ``if ($x)``, ``if (isset($x))``, ``if (!empty($x))`` and ``if ($x != '')``."""
        if b - a > 2 and self.text[b - 2] in ("!=", "!==") and not self.text[b - 1]:
            b -= 2
        elif b - a > 2 and self.text[a + 1] in ("!=", "!==") and not self.text[a]:
            a += 2
        first = [self.fold(t) for t in self.text[a:a + 3]]
        skip = 2 if first[:2] == ["isset", "("] else 3 if first == ["!", "empty", "("] else 0
        return self.path_of(a + skip, b - 1 if skip else b)

    def _equal_to_literals(self, a: int, b: int) -> Set[str]:
        """Variables that equal some literal wherever ``x == 'a' || x == 'b'`` holds."""
        tests: List[str] = [""]
        joined: List[str] = []
        for j in range(a, min(b, a + 200)):
            self.budget -= 1
            t = self.text[j] if self.kind[j] in "oi" else ""
            if t in _LOGIC:
                joined.append(t)
                tests.append("")
            elif t in ("==", "===") and j > a and self.kind[j + 1] in "sn":
                tests[-1] = self._compared(j - 1)
        mixed = {key for n, op in enumerate(joined) if op in ("||", "or") and tests[n] != tests[n + 1]
                 for key in tests[n:n + 2]}
        return set(tests) - mixed - {""}

    def _compared(self, last: int) -> str:
        """The variable compared in ``x ==`` or ``strtolower($x) ==``; '' for ``typeof x ==``."""
        opener = self.mate[last] if self.text[last] == ")" else 0
        if opener > 0:
            if self.fold(self.text[opener - 1]) not in ("strtolower", "strtoupper", "trim", "("):
                return ""
            last -= 1
        key, first = self._target(last)
        return "" if first > 0 and self.text[first - 1] == "typeof" else key

    def _enter(self, i: int) -> None:
        if len(self.frames) < _MAX_FRAMES:
            self.frames.append(_Frame(self.mate[i], i in self.bodies))
            for key in self.settled.get(i, ()):
                self.assign(key, _CONST)

    def _leave(self) -> None:
        frame = self.frames.pop()
        if frame.saved:
            self.env, self.members = frame.saved
            return
        parent = self.frames[-1]
        for key, old in frame.undo.items():
            if key in frame.own:
                self._put(key, old)
                continue
            before, now = old or self.source_value(key, -1), self.env.get(key)
            if self.nonempty and self.nonempty.get(frame.end) == key:
                before = None                   # without a value it is harmless where the block did not run
            if before is not None and now is not None and before.level and before != now:
                self._put(key, _either([before, now]) if old else None)     # the block may not have run
            parent.undo.setdefault(key, old)

    def _put(self, key: str, value: Optional[_Val]) -> None:
        if value is None:
            self.env.pop(key, None)
            return
        self.env[key] = value
        root, dot, _ = key.partition(".")
        if dot:
            self.members.setdefault(root, set()).add(key)

    def assign(self, key: str, value: Optional[_Val], declared: str = "") -> None:
        frame = self.frames[-1]
        if declared == "var":
            frame = next(f for f in reversed(self.frames) if f.function)
        old = self.env.get(key)
        self.frames[-1].undo.setdefault(key, old)
        frame.undo.setdefault(key, old)
        if declared:
            frame.own.add(key)
        for child in self.members.pop(key, ()):
            self.frames[-1].undo.setdefault(child, self.env.get(child))
            self.env.pop(child, None)
        self._put(key, value)

    # -- ranges of tokens -- #

    def _is_operand(self, i: int) -> bool:
        k = self.kind[i]
        return k in "svnr)" or (k == "i" and self.text[i] not in _GLUE)

    def expr_end(self, i: int) -> int:
        """Where the expression starting at *i* stops: ; , a closer, or two operands in a row."""
        first = i
        while i < self.size and self.budget > 0:
            self.budget -= 1
            k, t = self.kind[i], self.text[i]
            if k == ")" or (k == "o" and t in ";,"):
                return i
            if i > first and (k in "svnri" and t not in _GLUE or t == '"') and self._is_operand(i - 1):
                return i
            i = self.mate[i] + 1 if k == "(" else i + 1
        return min(i, self.size)

    def split(self, a: int, b: int, separator: str = ",") -> List[Tuple[int, int]]:
        parts, start, i = [], a, a
        while i < b:
            self.budget -= 1
            if self.kind[i] == "o" and self.text[i] == separator:
                parts.append((start, i))
                start = i + 1
            i = self.mate[i] + 1 if self.kind[i] == "(" else i + 1
        if start < b:
            parts.append((start, b))
        return parts

    def args(self, opener: int) -> List[Tuple[int, int]]:
        return self.split(opener + 1, min(self.mate[opener], self.size)) if self.budget > 0 else []

    def arg(self, args: List[Tuple[int, int]], n: int) -> _Val:
        return self.value(*args[n]) if n < len(args) else _CONST

    def path_of(self, a: int, b: int) -> str:
        """``req.query.id`` as a key if the range is only that, else ''."""
        path, i, wanted = "", a, True
        while i < min(b, a + 24):
            k, t = self.kind[i], self.text[i]
            if wanted and k in "iv":
                path, wanted = f"{path}.{t}" if path else t, False
            elif not wanted and k == "o" and t in self.member:
                wanted = True
            elif not wanted and t == "[" and self.mate[i] == i + 2 and self.kind[i + 1] in "sn":
                path += "." + self.text[i + 1]
                i += 2
            else:
                return ""
            i += 1
        return "" if wanted or i < b else path

    # -- evaluating -- #

    def value(self, a: int, b: int, depth: int = 0) -> _Val:
        if a >= b:
            return _CONST
        if depth > _MAX_DEPTH or self.budget <= 0:
            return _UNKNOWN
        self.budget -= 4
        a, question, logic, compare, function = self._outline(a, b)
        if function or self.fold(self.text[a]) in _FUNCTION_WORDS:
            return _CONST
        if question >= 0:
            return self._ternary(a, question, b, depth)
        if logic:
            return self._alternatives(a, logic, b, depth)
        return _CONST if compare else self._sum(a, b, depth)

    def _outline(self, a: int, b: int) -> Tuple[int, int, List[int], bool, bool]:
        """Operators at the top level of a range that decide how to read it."""
        question, compare, function = -1, False, False
        logic: List[int] = []
        i = start = a
        while i < b:
            self.budget -= 1
            k, t = self.kind[i], self.text[i]
            if k == "(":
                i = self.mate[i]
            elif k == "o" or k == "i":
                if t == "?":
                    question = i
                    break
                if t == "=" and i + 1 < b:
                    start, logic, compare = i + 1, [], False        # a = b = value
                elif t in _LOGIC:
                    logic.append(i)
                    compare = False
                elif t in _COMPARE:
                    compare = True
                elif t == "=>":
                    function = True
                    break
            i += 1
        return start, question, logic, compare, function

    def _ternary(self, a: int, question: int, b: int, depth: int) -> _Val:
        nested, i = 0, question + 1
        while i < b:
            self.budget -= 1
            k, t = self.kind[i], self.text[i]
            if k == "(":
                i = self.mate[i]
            elif k == "o" and t == "?":
                nested += 1
            elif k == "o" and t == ":":
                if not nested:
                    break
                nested -= 1
            i += 1
        if i == question + 1:                                       # PHP a ?: b
            return _either([self.value(a, question, depth + 1), self.value(i + 1, b, depth + 1)])
        with_guards = self._guarded(a, question)
        chosen = _CONST if self._is_listed(a, question, i) else with_guards(question + 1, i, depth + 1)
        return _either([chosen, with_guards(i + 1, b, depth + 1)])

    def _is_listed(self, a: int, question: int, colon: int) -> bool:
        """``list.includes(X) ? X : y`` for an X that is more than a name."""
        wanted = self.text[question + 1:colon]
        if not 3 < len(wanted) < 60:
            return False
        return any(self.text[j] in ("includes", "has", "in_array") and self.text[j + 2:j + 2 + len(wanted)] == wanted
                   for j in range(a, question))

    def _alternatives(self, a: int, logic: List[int], b: int, depth: int) -> _Val:
        out, start = [], a
        evaluate: Callable[[int, int, int], _Val] = self.value
        for op in logic:
            if self.text[op] in ("&&", "and"):
                evaluate = self._guarded(start, op)
            else:
                out.append(evaluate(start, op, depth + 1))
            start = op + 1
        out.append(evaluate(start, b, depth + 1))
        return _either(out)

    def _sum(self, a: int, b: int, depth: int) -> _Val:
        values: List[_Val] = []
        i, numeric = a, False
        while i < b:
            self.budget -= 1
            k, t = self.kind[i], self.text[i]
            if k == "o" or k == ")":
                numeric = numeric or (t in _ARITHMETIC and i > a)
                i += 1
                if t == "!":
                    i = self._operand(i, b, depth)[1]
                    values.append(_CONST)
            elif t in ("as", "satisfies") and k == "i" and values:
                i = self._operand(i + 1, b, depth)[1]
            else:
                v, i = self._operand(i, b, depth)
                values.append(v)
        if numeric and not any(v.text.strip("\0\1") for v in values):
            return _CONST
        return _concat(values) if values else _CONST

    def _operand(self, i: int, b: int, depth: int) -> Tuple[_Val, int]:
        if i >= b:
            return _CONST, b
        k, t = self.kind[i], self.text[i]
        if k == "i" and self.fold(t) in _PREFIX_WORDS and i + 1 < b:
            return self._operand_after(i, b, depth)
        if k == "i" and t in ("typeof", "delete", "void"):
            return _CONST, self._operand(i + 1, b, depth + 1)[1] if depth < _MAX_DEPTH else b
        if k in "iv":
            return self._chain(i, i + 1, b, depth, _CONST, t)
        if k == "(":
            return self._group(i, b, depth)
        return self._chain(i, i + 1, b, depth, _Val(text=t[:_TEXT_LIMIT] if k == "s" else ""), None)

    def _operand_after(self, i: int, b: int, depth: int) -> Tuple[_Val, int]:
        if depth >= _MAX_DEPTH:
            return _UNKNOWN, b
        return self._operand(i + 1, b, depth + 1)

    def _group(self, i: int, b: int, depth: int) -> Tuple[_Val, int]:
        end, t = min(self.mate[i], b), self.text[i]
        if t == "(":
            cast = self.text[i + 1].lower() if end == i + 2 and self.kind[i + 1] == "i" else ""
            if cast in _NUMERIC_CASTS and end + 1 < b and depth < _MAX_DEPTH:
                return _CONST, self._operand(end + 1, b, depth + 1)[1]
            value = _CONST if cast in _PHP_CASTS else self.value(i + 1, end, depth + 1)
        elif t in ("`", '"', "<<<"):
            value = self._interpolated(i + 1, end, depth)
        elif t in "[{":
            value = self._container(i, end, depth)
        else:
            return _CONST, end + 1                                  # a JSX element
        return self._chain(i, end + 1, b, depth, value, None)

    def _interpolated(self, a: int, b: int, depth: int) -> _Val:
        values, i = [], a
        while i < b:
            self.budget -= 1
            if self.text[i] == "${" and self.kind[i] == "(":
                end = min(self.mate[i], b)
                values.append(self.value(i + 1, end, depth + 1))
                i = end + 1
            else:
                v, i = self._operand(i, b, depth + 1)
                values.append(v)
        if not values:
            return _CONST
        merged = _concat(values)
        return merged._replace(built=merged.dyn)

    def _container(self, opener: int, end: int, depth: int) -> _Val:
        values = []
        for a, b in self.split(opener + 1, end):
            colon = next((j for j in range(a, min(a + 3, b))
                          if self.kind[j] == "o" and self.text[j] in (":", "=>")), -1)
            if colon >= 0 and self.kind[colon - 1] != ")":
                a = colon + 1
            values.append(self.value(a, b, depth + 1))
        if not values:
            return _CONST
        return _merge(values, "".join(v.text for v in values), False)._replace(
            level=min(1, max(v.level for v in values)))

    def _chain(self, start: int, i: int, b: int, depth: int, value: _Val, path: Optional[str]) -> Tuple[_Val, int]:
        """Member accesses, indexes and calls that follow an operand."""
        parts = 1
        while i < b:
            self.budget -= 1
            k, t = self.kind[i], self.text[i]
            if k == "(" and t in "[(`":
                path, value = self._applied(path, value, i, (start, depth, parts))
            elif k == "o" and t in self.member:
                if i + 1 < b and self.kind[i + 1] in "iv":
                    path, value = self._step(path, value, self.text[i + 1], parts)
                    i += 1
            elif k != "o" or t not in ("!", "++", "--"):
                break
            i = self.mate[i] + 1 if self.kind[i] == "(" else i + 1
            parts += 1
        return (value if path is None else self.resolve(path, start)), min(i, b)

    def _applied(self, path: Optional[str], value: _Val, i: int, at: Tuple[int, int, int]) -> Tuple[Optional[str], _Val]:
        """An index, a call or a tagged template at *i*."""
        start, depth, parts = at
        if self.text[i] == "(":
            result = self.call(path, value, i, start, depth)
            if self.project and result != _CONST:
                result = self.project.result(self, i, result)
            return None, result
        if self.text[i] == "`":
            return None, _CONST                                     # sql`...`, html`...`
        key = self.text[i + 1] if self.mate[i] == i + 2 and self.kind[i + 1] in "sn" else ""
        if not key and path is not None:
            value, path = self.resolve(path, start), None
        return self._step(path, value, key, parts)

    @staticmethod
    def _step(path: Optional[str], value: _Val, name: str, parts: int) -> Tuple[Optional[str], _Val]:
        if path is not None:
            return (f"{path}.{name}" if parts < 8 else path), value
        if name in ("length", "size"):
            return None, _CONST
        return None, value._replace(level=2) if value.level else value

    def resolve(self, path: str, token: int) -> _Val:
        name = path.rpartition(".")[2]
        if name in ("length", "size"):
            return _CONST
        known = self._known(path)
        if known is None:
            known = self.source_value(path, token)
        if known is not None and known != _UNKNOWN:
            return known
        hinted = self.named_value(name)
        if hinted is not None:
            return hinted
        if _CONSTANT_NAME.match(name) or _PLACEHOLDERS.search(name) or self.is_fixed(path):
            return _CONST
        return _UNKNOWN

    def _known(self, path: str) -> Optional[_Val]:
        """What was assigned to *path*, or to the nearest object that holds it."""
        key = path
        while key:
            known = self.env.get(key)
            if known is not None:
                if key == path:
                    return known
                return known._replace(level=2) if known.level else _UNKNOWN
            key = key.rpartition(".")[0]
        return None

    def source_value(self, path: str, token: int) -> Optional[_Val]:
        raise NotImplementedError

    def named_value(self, name: str) -> Optional[_Val]:
        """What an unknown name suggests about its value."""
        if _NUMERIC_NAME.search(name):
            return _CONST
        return _UNKNOWN.cleaned(_HTML) if _ESCAPED_NAME.search(name) else None

    def is_fixed(self, path: str) -> bool:
        return False

    def call(self, path: Optional[str], receiver: _Val, opener: int, start: int, depth: int) -> _Val:
        raise NotImplementedError

    def join_args(self, opener: int, depth: int, skip: int = 0) -> _Val:
        values = [self.value(a, b, depth + 1) for a, b in self.args(opener)[skip:]]
        return _concat(values) if values else _CONST

    # -- checks that make a value acceptable -- #

    def guard_at(self, i: int) -> Tuple[str, int]:
        """If the call at *i* validates a variable: its key and the contexts it is then safe for."""
        raise NotImplementedError

    def _guards(self, a: int, b: int) -> List[Tuple[str, int]]:
        out = []
        for i in range(a, min(b, a + 400)):
            self.budget -= 1
            if self.kind[i] == "i" and i + 1 < b and self.text[i + 1] == "(":
                key, contexts = self.guard_at(i)
                if key:
                    out.append((key, contexts))
                elif self.project:
                    out += self.project.guards(self, i)
        return out

    def _apply_guards(self, a: int, b: int) -> None:
        if self.budget > 0:
            for key, contexts in self._guards(a, b):
                self.assign(key, self.resolve(key, a).cleaned(contexts))

    def _guarded(self, a: int, b: int) -> Callable[[int, int, int], _Val]:
        """An evaluator for code that only runs when the condition at [a, b) was tested."""
        guards = self._guards(a, b) if self.budget > 0 else []
        if not guards:
            return self.value

        def evaluate(x: int, y: int, depth: int) -> _Val:
            saved = {key: self.env.get(key) for key, _ in guards}
            for key, contexts in guards:
                self._put(key, self.resolve(key, a).cleaned(contexts))
            result = self.value(x, y, depth)
            for key, old in saved.items():
                self._put(key, old)
            return result
        return evaluate

    # -- assignments -- #

    def on_assign(self, i: int) -> None:
        if self.budget <= 0 or i == 0:
            return
        end = self.expr_end(i + 1)
        value = self.value(i + 1, end)
        last = i - 1
        if self.kind[last] == ")" and self.text[last] in "}]" and self._is_pattern(self.mate[last]):
            self._destructure(self.mate[last], i + 1, end, value)
            return
        name = self.typed.get(i)
        if name is not None:
            self.store(self.text[name], value, self.text[name - 1], i, end)
            return
        key, first = self._target(last)
        if self.text[i] in ("+=", ".="):
            old = self.resolve(key, i) if key else _UNKNOWN
            value = self.appended(old, value)
        if key:
            before = self.text[first - 1] if first else ""
            kept = [self.resolve(key, i)] if before in (")", "else") and not value.level else []
            self.store(key, _either([*kept, value]), before if before in ("const", "let", "var") else "", i, end)
        self.on_store(key, last, i, value)

    def appended(self, old: _Val, new: _Val) -> _Val:
        return _concat([old, new])

    def store(self, key: str, value: _Val, declared: str, i: int, end: int) -> None:
        self.assign(key, value, declared)

    def on_store(self, key: str, last: int, i: int, value: _Val) -> None:
        """Hook for sinks that are written to, such as innerHTML."""

    def _is_pattern(self, opener: int) -> bool:
        if opener < 0:
            return False
        before = self.text[opener - 1] if opener else ";"
        return before in ("const", "let", "var", ";", "{", "}", "(", "list")

    def _target(self, j: int) -> Tuple[str, int]:
        """The assigned name read backwards from *j*, and the token where it starts."""
        names: List[str] = []
        while j >= 0 and len(names) < 8:
            k, t = self.kind[j], self.text[j]
            if k == ")" and t == "]" and self.mate[j] == j - 2 and self.kind[j - 1] in "sn":
                names.append(self.text[j - 1])
                j -= 3
                continue
            if k not in "iv":
                return "", j
            names.append(t)
            if j < 2 or self.text[j - 1] not in self.member or self.kind[j - 1] != "o":
                return ".".join(reversed(names)), j
            j -= 2
        return "", j

    def _destructure(self, opener: int, a: int, b: int, value: _Val) -> None:
        path = self.path_of(a, b)
        declared = self.text[opener - 1] if opener else ""
        declared = declared if declared in ("const", "let", "var") else ""
        todo = [(opener, path)]
        while todo and self.budget > 0:
            group, base = todo.pop()
            for x, y in self.args(group):
                name, key, inner = self._pattern_item(x, y)
                at = f"{base}.{key}" if base and key else ""
                if inner >= 0:
                    if len(todo) < 50:
                        todo.append((inner, at))
                elif name:
                    got = self.resolve(at, x) if at else value._replace(level=2) if value.level else _UNKNOWN
                    self.assign(name, got, declared)

    def _pattern_item(self, x: int, y: int) -> Tuple[str, str, int]:
        """Of ``key: name = default``: the name, the key, and a nested pattern or -1."""
        if self.text[x] == "...":
            x += 1
        if x >= y:
            return "", "", -1
        key, name = self.text[x], x
        if x + 2 < y and self.text[x + 1] in (":", "=>"):
            name = x + 2
        if self.kind[name] == "(":
            return "", key, name
        return (self.text[name] if self.kind[name] in "iv" else ""), key, -1

    def loop_variable(self, key: str, a: int, b: int) -> None:
        value = self.value(a, b)
        self.assign(key, value._replace(level=2) if value.level else value)


# --------------------------------------------------------------------------- #
# JavaScript and TypeScript
# --------------------------------------------------------------------------- #

_NUMERIC_CASTS = frozenset(("int", "integer", "bool", "boolean", "float", "double"))
_PHP_CASTS = _NUMERIC_CASTS | {"string", "array", "object", "binary", "unset"}
_JS_REQUEST_NAMES = frozenset(("req", "request", "_req", "ctx", "context", "event"))
_JS_SERVER = re.compile(
    r"(?:^|\.)(?:_?req|request)\.(?:query|body|rawBody|params|headers|cookies|files|url|originalUrl|path|nextUrl)(?=\.|$)"
    r"|^(?:ctx|context)\.(?:query|querystring|params|headers|cookies)(?=\.|$)"
    r"|^event\.(?:queryStringParameters|pathParameters|body)(?=\.|$)")
# Always on the same host, so no way to send a browser elsewhere.
_JS_SAME_HOST = re.compile(r"(?i)(?:^|\.)(?:_?req|request)\.(?:url|originalUrl|path|headers\.(?:host|x-forwarded-host))$")
_JS_NOT_TEXT = re.compile(r"\.files(?:\.\w+)*\.(?:path|filename|size|destination|mimetype)$")
_JS_BROWSER = re.compile(
    r"^(?:(?:window|self|document|globalThis|top|parent)\.)*(?:location(?:\.(?:href|search|hash|pathname))?"
    r"|document\.(?:cookie|URL|documentURI|referrer|location(?:\.\w+)?))$|^window\.name$")
_JS_FIXED = re.compile(
    r"^(?:__dirname|__filename|undefined|null|true|false|NaN|Infinity|process\.(?:env|execPath|argv\.0|platform|pid|version)\b.*"
    r"|import\.meta\b.*|os\.EOL|path\.sep|(?:.*\.)?(?i:messages|i18n|l10n|translations|lang|language)\.\w+)$")
_JS_MODULES = {"child_process": "child_process", "fs": "fs", "fs/promises": "fs", "fs-extra": "fs",
               "graceful-fs": "fs", "shelljs": "child_process", "vm": "vm"}
_JS_MODULE_NAMES = {"cp": "child_process", "childProcess": "child_process", "child_process": "child_process",
                    "shell": "child_process", "shelljs": "child_process", "fs": "fs", "fsp": "fs", "fse": "fs",
                    "fsPromises": "fs", "vm": "vm"}
_JS_NUMBERS = frozenset("parseInt Number parseFloat Boolean BigInt isNaN isFinite Date Symbol ObjectId".split())
_JS_TRANSLATE = frozenset("__ _x _n t $t gettext ngettext translate".split())
_JS_PASS = frozenset(
    "String decodeURIComponent decodeURI unescape encodeURI atob btoa Buffer.from JSON.parse JSON.stringify URL "
    "URLSearchParams url.parse querystring.parse qs.parse Object.assign Object.values Object.keys Object.entries "
    "Object.fromEntries Array.from Array.of util.format path.join path.resolve path.normalize path.posix.join "
    "path.relative path.dirname structuredClone url.URL Object.freeze".split())
_JS_TESTS = frozenset(
    "includes startsWith endsWith indexOf lastIndexOf test has some every localeCompare charCodeAt codePointAt search "
    "hasOwnProperty isArray isInteger hasOwn findIndex push unshift getTime".split())
_JS_CONSTANT_CALL = re.compile(
    rf"^(?:Math\.\w+|process\.cwd|os\.tmpdir|require|(?:.*\.)?(?:{'|'.join(sorted(_JS_NUMBERS | _JS_TESTS))}))$")
_JS_READS_REQUEST = re.compile(r"^(?:req|request|ctx)\.(?:get|header|param)$")
_JS_ESCAPES = (
    (re.compile(r"^encodeURIComponent$|(?i:slugif|^slug$)"), _URL | _HTML | _PATH),
    (re.compile(r"(?i)^(?:shell_?(?:escape|quote)|escape_?shell(?:_?arg)?|quote)$"), _SHELL),
    (re.compile(r"(?i)^(?:escapeId|escapeLiteral|escapeIdentifier|sqlstring|quoteIdentifier|quoteIdent)$"), _SQL),
    (re.compile(r"(?i)^(?:sanitize_?file_?name|basename)$"), _PATH),
    (re.compile(r"(?i)escape|sanitiz|sanitis|purify|htmlencode|encodehtml|encodeentit|^encode$|^esc$"), _HTML | _SQL),
)
_JS_ALLOWS = re.compile(r"(?i)^(?:is|has|check|validate|verify|assert).*(?:valid|allow|safe|trust|permit|url|path|file)"
                        r"|allow(?:ed)?$|whitelist|allowlist")
_JS_EVALS = frozenset(("eval", "window.eval", "globalThis.eval", "global.eval", "self.eval"))
_JS_VM = frozenset("vm.runInNewContext vm.runInThisContext vm.runInContext vm.compileFunction vm.Script".split())
_JS_EXEC = frozenset(("child_process.exec", "child_process.execSync", "execa.command", "execa.commandSync",
                      "execaCommand", "execaCommandSync"))
_JS_SPAWN = frozenset(f"child_process.{n}{s}" for n in ("spawn", "execFile") for s in ("", "Sync"))
_JS_FILES = frozenset(f"fs.{n}{s}" for s in ("", "Sync") for n in (
    "readFile", "writeFile", "appendFile", "open", "unlink", "rm", "rmdir", "readdir", "createReadStream",
    "createWriteStream", "copyFile", "rename", "mkdir", "readJson", "outputFile", "remove"))
_JS_QUERY = frozenset("query execute raw exec run all get each prepare queryRawUnsafe $queryRawUnsafe $executeRawUnsafe "
                      "whereRaw many one none any oneOrNone manyOrNone".split())
_JS_FETCH = re.compile(
    r"^(?:fetch|got|axios|request|needle|superagent|nodeFetch|node_fetch|urllib\.request)$"
    r"|^(?:axios|got|request|needle|superagent|http|https|rp|\$?http)\.(?:get|post|put|patch|delete|head|request|stream)$")
_JS_MERGE = re.compile(r"(?:^|\.)(?:merge|mergeWith|mergeDeep|deepMerge|deepmerge|defaultsDeep|deepExtend)$")
_JS_PATH_SINKS = {
    **dict.fromkeys(_JS_EVALS | _JS_VM, "_sink_code"), **dict.fromkeys(_JS_EXEC, "_sink_shell"),
    **dict.fromkeys(_JS_SPAWN, "_sink_spawn"), **dict.fromkeys(_JS_FILES, "_sink_file"),
    **dict.fromkeys(("open", "window.open"), "_sink_redirect")}
_JS_NAME_SINKS = {
    **dict.fromkeys(("Function", "eval", "unserialize"), "_sink_code"), "extend": "_sink_merge",
    **dict.fromkeys(("sendFile", "sendfile", "download"), "_sink_file"),
    **dict.fromkeys(("write", "writeln", "insertAdjacentHTML", "html", "send", "end"), "_sink_html"),
    **dict.fromkeys(("redirect", "assign", "replace"), "_sink_redirect"),
    **dict.fromkeys(("setTimeout", "setInterval"), "_sink_timer")}
_RESPONSE = re.compile(r"(?:^|\.)(?:_?res|response|reply)(?:\.\(\))*$")
_JS_BEFORE_METHOD = frozenset("{ } ; , async private public protected static override abstract *".split())
_JS_FN_BLOCKS = frozenset(("if", "for", "while", "switch", "catch", "with"))


class _JsFlow(_Flow):
    words = {"const": "on_declare", "let": "on_declare", "var": "on_declare", "of": "on_of", "if": "on_condition",
             "rejectUnauthorized": "on_tls", "dangerouslySetInnerHTML": "on_react_html", "$where": "on_where",
             "while": "on_condition", "return": "on_return"}

    def __init__(self, source: SourceFile, lexer: _Lexer):
        super().__init__(source, lexer)
        self.imports: Dict[str, str] = {}
        self.local: Set[str] = set()
        for i in range(self.size):
            if self.kind[i] == "s":
                module = _JS_MODULES.get(self.text[i][5:] if self.text[i].startswith("node:") else self.text[i])
                if module:
                    self._import(i, module)
            elif self.text[i] == "function" and i + 1 < self.size:
                self.local.add(self.text[i + 1])

    # -- names -- #

    def _import(self, i: int, module: str) -> None:
        """Names bound by ``import {exec as run} from`` or ``= require(...)`` before token *i*."""
        j = i - 2
        if i < 2 or self.text[i - 1] != "from":
            if i < 3 or self.text[i - 2] not in ("require", "import") or self.text[i - 1] != "(":
                return
            j = i - 3
            while j > 0 and self.text[j] in ("=", "await"):
                j -= 1
            if self.text[i + 1:i + 3] == [")", "."]:
                module = ".".join([module, *self.text[i + 3:i + 4]])        # require("child_process").exec
        if self.text[j] != "}" or self.kind[j] != ")":
            self.imports[self.text[j]] = module
            return
        for a, b in self.args(self.mate[j]):
            if a < b <= a + 3:
                self.imports[self.text[b - 1]] = f"{module}.{self.text[a]}"

    def canonical(self, path: str) -> str:
        first, dot, rest = path.partition(".")
        known = self.imports.get(first)
        if known is None and (dot or first in ("exec", "execSync") and first not in self.local):
            known = _JS_MODULE_NAMES.get(first) if dot else f"child_process.{first}"
        known = known or first
        return f"{known}.{rest}".replace("fs.promises.", "fs.") if dot else known

    def callee(self, i: int) -> str:
        """Full name of the function called at *i*; '()' stands for a call in the middle."""
        names, j = [self.text[i]], i
        while j >= 2 and self.text[j - 1] in (".", "?.") and len(names) < 8:
            j -= 2
            k = self.kind[j]
            if k == "i":
                names.append(self.text[j])
                continue
            opener = self.mate[j] if k == ")" else -1
            if opener > 0 and self.text[opener] == "(" and self.kind[opener - 1] == "i":
                if self.text[opener - 1] == "require":
                    names.append(_JS_MODULES.get(self.text[j - 1].replace("node:", ""), "require"))
                    break
                names += ["()", self.text[opener - 1]]
                j = opener - 1
                continue
            names.append("()" if k == ")" else "/")
            break
        return self.canonical(".".join(reversed(names)))

    def source_value(self, path: str, token: int) -> Optional[_Val]:
        if self.project and self.project.is_checked(path):
            return None
        if _JS_SERVER.search(path) and not _JS_NOT_TEXT.search(path):
            return _tainted(_SERVER, token, _URL if _JS_SAME_HOST.search(path) else 0)
        if _JS_BROWSER.match(path):
            settled = path.endswith(("location", "href", "pathname", "URL", "documentURI"))
            return _tainted(_BROWSER, token, _URL if settled else 0)
        return None

    def is_fixed(self, path: str) -> bool:
        return bool(_JS_FIXED.match(path))

    # -- what calls return -- #

    def call(self, path: Optional[str], receiver: _Val, opener: int, start: int, depth: int) -> _Val:
        if path is None:                        # f()(x), or (0, m.escape)(x) from a bundler
            base, name = "", next((self.text[j] for j in (opener - 1, opener - 2) if self.kind[j] == "i"), "")
        else:
            base, _, name = path.rpartition(".")
            receiver = self.resolve(base, start) if base else receiver
        if _JS_CONSTANT_CALL.match(path or name):
            return _CONST
        if path in _JS_PASS:
            return self._pass(path, opener, depth)
        if _JS_READS_REQUEST.match(path or "") and self.text[opener + 1][:1] != "/":
            return _tainted(_SERVER, start)     # request.get('/x') is a client sending a request
        return self._method(name, receiver, opener, depth)

    def _pass(self, path: str, opener: int, depth: int) -> _Val:
        value = self.join_args(opener, depth)
        if path in ("URL", "url.URL", "url.parse"):
            return value.cleaned(_URL) if value.level and not _picks_host(value.text) else value
        return value._replace(level=2) if value.level and path in ("String", "JSON.stringify", "JSON.parse") else value

    def _method(self, name: str, receiver: _Val, opener: int, depth: int) -> _Val:
        contexts = next((c for pattern, c in _JS_ESCAPES if pattern.search(name)), 0)
        if contexts:
            inner = self.join_args(opener, depth) if self.mate[opener] > opener + 1 else receiver
            return (inner if inner.dyn else _UNKNOWN).cleaned(contexts)
        if name in _JS_TRANSLATE:
            return self.join_args(opener, depth)
        if name in ("replace", "replaceAll"):
            return self._replace(receiver, opener, depth)
        return _CONST if name in ("map", "fill") and self._only_placeholders(opener) else \
            self._text_method(name, receiver, opener, depth)

    def _text_method(self, name: str, receiver: _Val, opener: int, depth: int) -> _Val:
        if name == "concat":
            return _concat([receiver, self.join_args(opener, depth)])
        if name == "join":
            return receiver._replace(level=2 if receiver.level else 0, built=receiver.dyn)
        if receiver.level:
            return receiver._replace(level=2)
        return receiver if name in ("trim", "toString", "trimEnd", "slice", "toLowerCase", "toUpperCase") else _UNKNOWN

    def _only_placeholders(self, opener: int) -> bool:
        """``ids.map(() => '?')`` and ``ids.map((_, i) => `$${i + 1}`)``."""
        texts = [self.text[i] for i in range(opener, min(self.mate[opener], opener + 25)) if self.kind[i] == "s"]
        return bool(texts) and all(t and set(t) <= set("?,()$: @") for t in texts)

    def _replace(self, receiver: _Val, opener: int, depth: int) -> _Val:
        args = self.args(opener)
        if len(args) < 2:
            return receiver
        first = args[0][0]
        pattern = self.text[first] if self.kind[first] == "r" else ""
        if _REPLACE_ALLOW.search(pattern) and pattern.endswith(("g", "gi", "ig")):
            return receiver.cleaned(_ALL)
        if pattern and re.match(r"/(?:\\?</|\[[^\]]*<)", pattern) and "g" in pattern.rpartition("/")[2]:
            receiver = receiver.cleaned(_HTML)
        return _either([receiver, self.value(*args[1], depth + 1)])._replace(text=receiver.text)

    def guard_at(self, i: int) -> Tuple[str, int]:
        name, opener = self.text[i], i + 1
        args = self.args(opener)
        if not args:
            return "", 0
        key = self.path_of(*args[-1 if name == "hasOwn" else 0])
        if name in ("includes", "has", "indexOf", "hasOwnProperty", "hasOwn"):
            if self.kind[args[0][0]] == "s" and self.text[i - 1] == ".":     # file.includes('..')
                return self._target(i - 2)[0], _PATH
            return key, _ALL
        if name == "startsWith":
            return self._target(i - 2)[0], _PATH | _URL
        pattern = self._tested_pattern(i) if name == "test" else ""
        if pattern:
            return (key, _ALL) if pattern.startswith("/^") and pattern.endswith("$") else ("", 0)
        return (key, _ALL) if _JS_ALLOWS.search(name) else ("", 0)

    def _tested_pattern(self, i: int) -> str:
        """The regular expression of ``/x/.test`` without its flags."""
        if i < 2:
            return ""
        written = self.text[i - 2] if self.kind[i - 2] == "r" else ""
        named = self.project.pattern(self, self.text[i - 2]) if self.project else ""
        return (written or named).rpartition("/")[0]

    # -- statements -- #

    def on_declare(self, i: int) -> None:
        if i + 2 >= self.size or self.text[i + 2] != ":":
            return
        j = i + 3
        while j < min(self.size, i + 60):
            if self.kind[j] == "o" and self.text[j] in ("=", ";"):
                if self.text[j] == "=":
                    self.typed[j] = i + 1
                return
            j = self.mate[j] + 1 if self.kind[j] == "(" else j + 1

    def on_of(self, i: int) -> None:
        if i > 1 and self.kind[i - 1] == "i" and self.text[i - 2] in ("const", "let", "var", "("):
            self.loop_variable(self.text[i - 1], i + 1, self.expr_end(i + 1))

    def on_open(self, i: int) -> None:
        if self.text[i] != "{" or i == 0:
            return
        params = self._parameters(i - 1)
        if params:
            self.bodies[i] = params
        self._enter(i)
        if params and self.frames[-1].end == self.mate[i]:
            self._bind_parameters(*params)

    def _parameters(self, last: int) -> Optional[Tuple[int, int]]:
        """The parameter list if a function body opens after token *last*."""
        if self.text[last] == "=>":
            last -= 1
        elif self.text[last] != ")" or self.text[max(0, self.mate[last] - 1)] in _JS_FN_BLOCKS:
            return None
        if last >= 0 and self.kind[last] == "i":
            return last, last + 1
        if last >= 0 and self.kind[last] == ")" and self.text[last] == ")" and self.mate[last] >= 0:
            return self.mate[last] + 1, last
        return None

    def _bind_parameters(self, a: int, b: int) -> None:
        if self.budget <= 0:
            return
        params = self.split(a, b)
        handler = len(params) > 1 and self.text[params[1][0]] in ("res", "response", "reply", "_res")
        for x, y in params:
            if x < y and self.text[x] == "{" and self.kind[x] == "(":
                for u, v in self.args(x):
                    name, key, _ = self._pattern_item(u, v)
                    got = self.source_value(f"req.{key}", u) if handler else None
                    if name:
                        self.assign(name, got or _UNKNOWN, "let")
            elif x < y and self.kind[x] == "i" and self.text[x] not in _JS_REQUEST_NAMES:
                self.assign(self.text[x], _UNKNOWN, "let")

    def store(self, key: str, value: _Val, declared: str, i: int, end: int) -> None:
        if "." not in key and end - i <= 12:
            words = self.text[i + 1:end]
            if "promisify" in words and len(words) > 2:
                self.imports[key] = self.canonical(self.path_of(end - words[::-1].index("("), end - 1))
        if key in _JS_REQUEST_NAMES and "require" not in self.text[i + 1:i + 3]:
            return
        self.assign(key, value, declared)

    def on_store(self, key: str, last: int, i: int, value: _Val) -> None:
        name = self.text[last]
        if name in ("innerHTML", "outerHTML") and self.text[last - 1] in (".", "?."):
            added = self.value(i + 1, self.expr_end(i + 1))
            self.check("JS-HTML", last, added, _HTML, loose=True)
        elif re.match(r"^(?:(?:window|document|self|top|parent)\.)*location(?:\.href)?$", key):
            before = self.text[last - key.count(".") * 2 - 1] if last else ""
            if before not in ("const", "let", "var") and _picks_host(value.text):
                self.check("JS-REDIRECT", last, value, _URL)
        elif name == "NODE_TLS_REJECT_UNAUTHORIZED" or (
                name == "]" and self.text[last - 1] == "NODE_TLS_REJECT_UNAUTHORIZED"):
            if self.text[i + 1:i + 2] == ["0"]:
                self.report("JS-TLS", last)
        elif name == "]" and self.text[self.mate[last] - 1] == "]":
            self._check_two_level(last)

    def _check_two_level(self, last: int) -> None:
        """``target[a][b] = value`` with *a* from the request."""
        inner_end = self.mate[last] - 1
        opener = self.mate[inner_end]
        if opener > 0:
            value = self.value(opener + 1, inner_end)
            if value.confirmed(_CODE):
                self.report("JS-PROTO", last, value)

    def on_tls(self, i: int) -> None:
        # Beside requestCert it is about client certificates, on a server.
        if self.text[i + 1:i + 3] in ([":", "false"], ["=", "false"], ["attr=", "false"]) \
                and "requestCert" not in self.text[max(0, i - 8):i + 8]:
            self.report("JS-TLS", i)

    def on_where(self, i: int) -> None:
        if self.text[i + 1:i + 2] == [":"]:
            value = self.value(i + 2, self.expr_end(i + 2))
            if value.built or value.level:
                self.check("JS-EVAL", i, value, _CODE, loose=True)

    def on_react_html(self, i: int) -> None:
        if self.text[i + 1:i + 2] not in (["attr="], [":"]) or i + 2 >= self.size or self.kind[i + 2] != "(":
            return
        a, end = i + 2, min(self.mate[i + 2], self.size)
        while a < end and self.text[a] == "{" and self.kind[a] == "(":
            a += 1
        if self.text[a:a + 2] == ["__html", ":"]:
            a += 2
            if self.text[a] in ("string", "any", "TrustedHTML") and self.text[a + 1] in ("}", "|", ";"):
                return                          # a type, not a value
        if "<style" in self.source.line_at(self.line(i)):
            return
        self.check("JS-HTML", i, self.value(a, self.expr_end(a)), _HTML, loose=True)

    # -- calls -- #

    def on_call(self, i: int) -> None:
        name, before = self.text[i], self.text[i - 1] if i else ""
        if before == "function" or self.budget <= 0:
            return
        if self._is_definition(i):
            return
        path = self.callee(i)
        sink = _JS_PATH_SINKS.get(path) or _JS_NAME_SINKS.get(name)
        if sink is None:
            sink = "_sink_fetch" if _JS_FETCH.match(path) else "_sink_merge" if _JS_MERGE.search(path) else ""
        if sink:
            getattr(self, sink)(i, path)
        if path in _JS_EXEC:
            return
        if name in ("exec", "execSync"):
            self._sink_remote(i)
        if name in _JS_QUERY:
            self._sink_sql(i)

    def _sink_remote(self, i: int) -> None:
        """``connection.exec(`rm ${file}`)``: the text shows that it is a command, not a pattern."""
        value = self.arg(self.args(i + 1), 0)
        if value.built and re.match(r"[a-z][\w./-]* [^\s]", value.text) and not _SQL_START.match(value.text):
            self.check("JS-SHELL", i, value, _SHELL, loose=True)

    def _is_definition(self, i: int) -> bool:
        """``exec(command: string): void {`` in a class or an interface."""
        after = self.text[self.mate[i + 1] + 1:self.mate[i + 1] + 2]
        return after == ["{"] or after == [":"] and i > 0 and self.text[i - 1] in _JS_BEFORE_METHOD

    def _sink_timer(self, i: int, path: str) -> None:
        value = self.arg(self.args(i + 1), 0)
        if value.built or value.level:
            self.check("JS-EVAL", i, value, _CODE, loose=value.text[:1] not in ("", "\0"))

    def _sink_code(self, i: int, path: str) -> None:
        if self.text[i] == "Function" and self.text[i - 1] != "new":
            return
        value = self.join_args(i + 1, 0) if self.text[i] == "Function" else self.arg(self.args(i + 1), 0)
        self.check("JS-EVAL", i, value, _CODE, loose=path in _JS_EVALS or self.text[i] == "Function")

    def _sink_shell(self, i: int, path: str) -> None:
        value = self.arg(self.args(i + 1), 0)
        self.check("JS-SHELL", i, value, _SHELL, loose=value.built)

    def _sink_spawn(self, i: int, path: str) -> None:
        args = self.args(i + 1)
        if not args:
            return
        words = self.text[args[-1][0]:args[-1][1]]
        with_shell = any(words[j:j + 3] == ["shell", ":", "true"] for j in range(min(len(words), 60)))
        program = self.arg(args, 0)
        if with_shell:
            value = _concat([program._replace(level=2 if program.level else 0), self.arg(args, 1)])
            self.check("JS-SHELL", i, value, _SHELL, loose=program.built)
        elif program.text.rpartition("/")[2] in ("sh", "bash", "zsh", "cmd", "cmd.exe", "powershell") and len(args) > 1:
            items = self.args(args[1][0]) if self.text[args[1][0]] == "[" else []
            if len(items) > 1 and self.text[items[0][0]] in ("-c", "/c", "-lc", "-Command"):
                value = self.arg(items, 1)
                self.check("JS-SHELL", i, value, _SHELL, loose=value.built)
        else:
            self.check("JS-SHELL", i, program, _SHELL)

    def _sink_file(self, i: int, path: str) -> None:
        args = self.args(i + 1)
        if not path.startswith("fs."):
            if not _RESPONSE.search(path.rpartition(".")[0]):
                return
            if len(args) > 1 and "root" in self.text[args[1][0]:args[1][1]]:
                return                          # Express refuses to leave the root
        self.check("JS-PATH", i, self.arg(args, 0), _PATH, origin=_SERVER)

    def _sink_html(self, i: int, path: str) -> None:
        args, name = self.args(i + 1), self.text[i]
        if name in ("write", "writeln") and path.rpartition(".")[0].rpartition(".")[2] == "document":
            self.check("JS-HTML", i, self.join_args(i + 1, 0), _HTML, loose=True)
        elif name == "insertAdjacentHTML":
            self.check("JS-HTML", i, self.arg(args, 1), _HTML, loose=True)
        elif name == "html" and "." in path:
            self.check("JS-HTML", i, self.arg(args, 0), _HTML)
        elif name in ("send", "end", "write") and _RESPONSE.search(path.rpartition(".")[0]):
            value = self.arg(args, 0)
            if re.search(r"<[a-zA-Z!/]", value.text):
                self.check("JS-HTML", i, value, _HTML, origin=_SERVER)

    def _sink_redirect(self, i: int, path: str) -> None:
        owner, _, name = path.rpartition(".")
        if name == "redirect":
            if not _RESPONSE.search(owner) and owner not in ("ctx", "context"):
                return
        elif name != "open" and not re.search(r"(?:^|\.)location$", owner):
            return
        args = self.args(i + 1)
        value = self.arg(args, 1 if name == "redirect" and len(args) > 1 and self.kind[args[0][0]] == "n" else 0)
        if _picks_host(value.text):
            self.check("JS-REDIRECT", i, value, _URL)

    def _sink_fetch(self, i: int, path: str) -> None:
        args = self.args(i + 1)
        if not args:
            return
        first = args[0][0]
        value = self.arg(args, 0)
        if self.text[first] == "{" and self.kind[first] == "(":
            for a, b in self.args(first):
                if self.text[a] in ("url", "uri", "host", "hostname", "baseURL") and (b == a + 1 or self.text[a + 1] == ":"):
                    value = self.value(a if b == a + 1 else a + 2, b)
                    break
        if _picks_host(value.text) and not self.source.is_test:     # tests call their own server
            self.check("JS-SSRF", i, value, _URL, origin=_SERVER)

    def _sink_merge(self, i: int, path: str) -> None:
        args = self.args(i + 1)
        if self.text[i] == "extend" and not (args and self.text[args[0][0]] == "true"):
            return
        for a, b in args[1:]:
            value = self.value(a, b)
            if value.confirmed(_CODE, _SERVER) or value.level == 1 and self.text[a] == "...":
                self.report("JS-PROTO", i, value)
                return

    def _sink_sql(self, i: int) -> None:
        args = self.args(i + 1)
        if not args:
            return
        value = self.value(*args[0])
        if self.text[args[0][0]] == "{":        # query({ text: `...` })
            for a, b in self.args(args[0][0]):
                if self.text[a] in ("text", "sql") and self.text[a + 1:a + 2] == [":"]:
                    value = self.value(a + 2, b)
        if value.built and _SQL_START.match(value.text):
            self.check("JS-SQLI", i, value, _SQL, loose=True)


# --------------------------------------------------------------------------- #
# PHP
# --------------------------------------------------------------------------- #

_PHP_SOURCES = re.compile(
    r"^\$(?:_(?:GET|POST|REQUEST|COOKIE)|HTTP_RAW_POST_DATA|HTTP_(?:GET|POST|COOKIE)_VARS)(?=\.|$)"
    r"|^\$_SERVER\.(?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO|PATH_TRANSLATED|ORIG_PATH_INFO)$")
_PHP_SAME_HOST = re.compile(r"^\$_SERVER\.(?:REQUEST_URI|PHP_SELF|PATH_INFO|HTTP_HOST|HTTP_X_FORWARDED_HOST)$")
_PHP_FILES = re.compile(r"^\$_FILES(?:\.[^.]*)*?\.(?:name|type|full_path)(?=\.|$)")
_PHP_PASS = frozenset(
    "trim ltrim rtrim chop strtolower strtoupper ucfirst ucwords lcfirst urldecode rawurldecode base64_decode "
    "html_entity_decode htmlspecialchars_decode stripslashes stripcslashes sprintf vsprintf implode join explode "
    "str_replace str_ireplace substr mb_substr strstr strrchr strrev nl2br strval array_merge array_values array_map "
    "array_filter reset end current array_pop array_shift json_decode iconv mb_convert_encoding utf8_encode utf8_decode "
    "wp_unslash hex2bin gzinflate gzuncompress str_rot13 strtr str_pad wordwrap addcslashes dirname realpath "
    "compact mb_strtolower mb_strtoupper parse_url pathinfo serialize preg_split unserialize array_reverse".split())
_PHP_CLEAN = {
    **dict.fromkeys("htmlspecialchars htmlentities esc_html esc_attr esc_textarea esc_js e h strip_tags wp_kses "
                    "wp_kses_post json_encode wp_json_encode sanitize_text_field".split(), _HTML),
    **dict.fromkeys("escapeshellarg escapeshellcmd".split(), _SHELL),
    **dict.fromkeys("mysqli_real_escape_string mysql_real_escape_string mysqli_escape_string mysql_escape_string "
                    "pg_escape_string pg_escape_literal pg_escape_identifier sqlite_escape_string esc_sql addslashes "
                    "real_escape_string escape_string quote quotestring quoteidentifier escapestring escape "
                    "esc_like".split(), _SQL),
    **dict.fromkeys("urlencode rawurlencode http_build_query".split(), _URL | _HTML | _PATH),
    **dict.fromkeys("esc_url esc_url_raw".split(), _HTML),
    **dict.fromkeys("wp_validate_redirect wp_sanitize_redirect".split(), _URL),
    **dict.fromkeys("basename sanitize_file_name validate_file".split(), _PATH),
    **dict.fromkeys("sanitize_key sanitize_title sanitize_html_class md5 sha1 hash crc32 bin2hex password_hash "
                    "base64_encode uniqid hash_hmac".split(), _ALL),
}
_PHP_NUMBERS = frozenset(
    "intval absint floatval doubleval boolval count strlen isset empty is_array is_string is_numeric in_array time date "
    "round floor ceil abs min max strpos stripos preg_match strcmp mb_strlen sizeof array_search filesize "
    "array_key_exists ctype_digit rand mt_rand random_int number_format ord".split())
_PHP_GUARDS = frozenset(
    "in_array array_key_exists ctype_digit ctype_alnum ctype_alpha ctype_xdigit is_numeric is_int validate_file "
    "wp_validate_redirect array_search".split())
_PHP_CHECKS = re.compile(r"(?i)^(?:\w+_)?(?:check|validate|verify|assert)(?:_|[A-Z])|^(?:check|validate|verify|assert)[A-Z]")
_PHP_ALLOWS = re.compile(r"(?i)^(?:is|has).*(?:valid|allow|safe|trust|permit)|whitelist|allowlist")
_PHP_ESCAPES = ((re.compile(r"(?i)html|saniti[sz]e|purify"), _HTML), (re.compile(r"(?i)quote|escape"), _SQL | _HTML))
_PHP_NOT_SQL = re.compile(r"(?i)die|error|log|format|print|highlight|quote|escape|parse")
_PHP_EXECS = frozenset("system exec shell_exec passthru popen proc_open pcntl_exec".split())
_PHP_CODE = frozenset("eval assert create_function call_user_func call_user_func_array".split())
_PHP_SQL_CALL = re.compile(r"(?i)quer|sql|^(?:exec|execute|prepare|raw|statement|select|insert|update|delete)$|raw$"
                           r"|^get_(?:results|row|var|col)$|^fetch|pg_send")
_PHP_SQL_NATIVE = re.compile(r"(?i)^(?:mysqli?|pg|sqlite|mssql|sqlsrv|oci)_(?:multi_|real_|unbuffered_|send_)?(?:query|parse|prepare)$")
_PHP_SQL_TEXT = re.compile(
    r"(?is)\b(?:select\s.+?\sfrom\s|insert\s+(?:ignore\s+)?into\s|replace\s+into\s|update\s.+?\sset\s|delete\s+from\s)")
_PHP_OPENERS = frozenset("file_get_contents fopen get_headers curl_init simplexml_load_file getimagesize copy".split())
_PHP_PATHS = frozenset(
    "readfile unlink file file_put_contents highlight_file show_source rmdir mkdir rename scandir opendir parse_ini_file".split())
_PHP_SINKS = {
    **dict.fromkeys(_PHP_EXECS | _PHP_CODE, "_sink_exec"), **dict.fromkeys(_PHP_OPENERS | {"curl_setopt"}, "_sink_open"),
    **dict.fromkeys(("printf", "print_r", "vprintf"), "_sink_print"),
    **dict.fromkeys(("header", "wp_redirect"), "_sink_redirect"),
    "unserialize": "_sink_unserialize", "move_uploaded_file": "_sink_upload"}
_PHP_MARKUP = re.compile(r"(?i)</?(?:[bip]|a|td|tr|th|li|ul|div|span|pre|img|input|h[1-6]|script|option|form|br|strong|em)\b")
_PHP_LOCATION = re.compile(r"(?i)^\s*(?:location|refresh)\s*:\s*(?:\d+\s*;\s*url=)?")


class _PhpFlow(_Flow):
    member = frozenset(("->", "?->", "::"))
    words = {**dict.fromkeys(("if", "elseif", "while"), "on_condition"),
             **dict.fromkeys(("echo", "print"), "on_echo"), **dict.fromkeys(("die", "exit"), "on_exit"),
             **dict.fromkeys(("include", "include_once", "require", "require_once"), "on_include"),
             "function": "on_function", "foreach": "on_foreach", "return": "on_return",
             **dict.fromkeys(("curlopt_ssl_verifypeer", "curlopt_ssl_verifyhost"), "on_tls")}

    def __init__(self, source: SourceFile, lexer: _Lexer):
        super().__init__(source, lexer)
        self.uses: Dict[int, List[str]] = {}
        # SQL and HTML strings holding input, by rule and input, in case no call is seen to use them.
        self.unread: Dict[Tuple[str, int], Tuple[int, _Val]] = {}
        self.part: Optional[_Val] = None                 # what the current .= adds
        self.upload_checked = False

    def fold(self, word: str) -> str:
        return word.lower()

    def run(self) -> List[AgentFinding]:
        super().run()
        for (rule, born), (token, value) in self.unread.items():
            if (rule, born) not in self.used:
                self.report(rule, token, value, reached=False)
        return sorted(self.found.values(), key=lambda f: (f.line, f.rule))

    # -- names -- #

    def source_value(self, path: str, token: int) -> Optional[_Val]:
        if path[:1] != "$":
            return None
        if self.project and path.partition(".")[0] in self.project.filtered:
            return None
        if _PHP_SOURCES.match(path):
            return _tainted(_SERVER, token, _URL if _PHP_SAME_HOST.match(path) else 0)
        return _tainted(_UPLOAD, token) if _PHP_FILES.match(path) else None

    def is_fixed(self, path: str) -> bool:
        """Constants and table names: ``PREFIX``, ``$wpdb->posts``."""
        return path[:1] != "$" or path.startswith("$wpdb.")

    # -- what calls return -- #

    def call(self, path: Optional[str], receiver: _Val, opener: int, start: int, depth: int) -> _Val:
        method = path is None or "." in path
        name = (path or self.text[opener - 1]).rpartition(".")[2].rpartition("\\")[2].lower()
        if name in _PHP_NUMBERS and not method:
            return _CONST
        if name in _PHP_CLEAN:
            value = self.join_args(opener, depth)
            return (value if value.dyn else _UNKNOWN).cleaned(_PHP_CLEAN[name])
        contexts = next((c for pattern, c in _PHP_ESCAPES if pattern.search(name)), 0)
        if contexts:
            return (self.join_args(opener, depth)._replace(dyn=True)).cleaned(contexts)
        return _UNKNOWN if method else self._function_result(name, opener, start, depth)

    def _function_result(self, name: str, opener: int, start: int, depth: int) -> _Val:
        if name == "file_get_contents" and self.text[opener + 1:opener + 2] == ["php://input"]:
            return _tainted(_SERVER, start)
        if name in ("filter_input", "filter_var"):
            return self._filter(name, opener, start, depth)
        if name in ("preg_replace", "str_replace"):
            return self._replace(name, opener, depth)
        if name in _PHP_PASS:
            applied = self.text[opener + 1].lower() if name == "array_map" and self.kind[opener + 1] == "s" else ""
            if applied in _PHP_NUMBERS:
                return _CONST
            value = self.join_args(opener, depth).cleaned(_PHP_CLEAN.get(applied, 0))
            return value._replace(level=2) if value.level else value
        return _UNKNOWN

    def _filter(self, name: str, opener: int, start: int, depth: int) -> _Val:
        words = self.text[opener:min(self.mate[opener], opener + 40)]
        filters = [w for w in words if w.startswith("FILTER_") and w not in ("FILTER_DEFAULT", "FILTER_UNSAFE_RAW")]
        args = self.args(opener)
        if name == "filter_input":
            value = _tainted(_SERVER, start)
        else:
            value = self.value(*args[0], depth + 1) if args else _CONST
        if not filters:
            return value
        if filters[0] in ("FILTER_VALIDATE_URL", "FILTER_SANITIZE_URL"):
            return value                        # says nothing about which host
        if filters[0] in ("FILTER_SANITIZE_SPECIAL_CHARS", "FILTER_SANITIZE_FULL_SPECIAL_CHARS", "FILTER_SANITIZE_STRING"):
            return value.cleaned(_HTML)
        return _CONST

    def _replace(self, name: str, opener: int, depth: int) -> _Val:
        args = self.args(opener)
        if len(args) < 3:
            return _UNKNOWN
        value = _either([self.value(*args[2], depth + 1), self.value(*args[1], depth + 1)])
        pattern = self.text[args[0][0]]
        if name == "preg_replace" and _REPLACE_ALLOW.search(pattern):
            return value.cleaned(_ALL)
        if pattern == "..":
            value = value.cleaned(_PATH)
        return value._replace(level=2) if value.level else value

    def guard_at(self, i: int) -> Tuple[str, int]:
        name, args = self.fold(self.text[i]), self.args(i + 1)
        if not args:
            return "", 0
        if name == "preg_match" and len(args) > 1:
            start = r"(?:\^|\\A)" if self.project else r"\^"         # the walk through one file stays as it was
            anchored = re.match(rf"^(\W){start}.*(?:\$|\\z|\\Z)\W?[a-zA-Z]*$", self.text[args[0][0]])
            return (self.path_of(*args[1]), _ALL) if anchored else ("", 0)
        if name not in _PHP_GUARDS and not _PHP_ALLOWS.search(name) and not _PHP_CHECKS.search(self.text[i]):
            return "", 0
        key = self.path_of(*args[0])
        if self.value(*args[0]).origin & _UPLOAD:
            self.upload_checked = True
        return (key, _ALL) if key.startswith("$") else ("", 0)

    # -- statements -- #

    def on_function(self, i: int) -> None:
        j = i + 1
        while j < min(self.size, i + 4) and self.text[j] != "(":
            j += 1
        if j >= self.size or self.text[j] != "(":
            return
        params, after = (j + 1, min(self.mate[j], self.size)), self.mate[j] + 1
        names: List[str] = []
        if self.text[after:after + 2] == ["use", "("]:
            names = [t for t in self.text[after + 2:self.mate[after + 1]][:60] if t[:1] == "$"]
            after = self.mate[after + 1] + 1
        while after < min(self.size, self.mate[j] + 16):
            if self.text[after] == "{":
                self.bodies[after], self.uses[after] = params, names
                return
            if self.text[after] == ";":
                return
            after += 1

    def on_open(self, i: int) -> None:
        text = self.text[i]
        if text == "`":
            value = self._interpolated(i + 1, min(self.mate[i], self.size), 0)
            self.check("PHP-EXEC", i, value, _SHELL)
        elif text == "(" and i and self.kind[i - 1] in "v)" and self.text[i - 1] not in ")}":
            self._variable_function(i)
        elif text == "{" and i in self.bodies and len(self.frames) < _MAX_FRAMES:
            self._enter(i)                      # a PHP function sees none of the outer variables
            self.frames[-1].saved = self.env, self.members
            self.env = {n: self.env[n] for n in self.uses[i] if n in self.env}
            self.members = {}
            self.upload_checked = False
        elif text == "{":
            self._enter(i)

    def _variable_function(self, i: int) -> None:
        """``$name(...)`` where the request supplies the name."""
        key, first = self._target(i - 1)
        if key.startswith("$") and "->" not in self.text[first:i]:
            value = self.resolve(key, first)
            self.check("PHP-EXEC", i - 1, value, _CODE)

    def on_foreach(self, i: int) -> None:
        if self.text[i + 1:i + 2] != ["("]:
            return
        end = min(self.mate[i + 1], self.size)
        at = next((j for j in range(i + 2, min(end, i + 80)) if self.fold(self.text[j]) == "as"), -1)
        if at < 0:
            return
        for a, b in self.split(at + 1, end, "=>"):
            if b == a + 1 and self.kind[a] == "v":
                self.loop_variable(self.text[a], i + 2, at)

    def on_echo(self, i: int) -> None:
        if i and self.text[i - 1] in ("->", "::", "function", "?->"):
            return
        a = i + 1
        while a < self.size and self.budget > 0:
            end = self.expr_end(a)
            if self.check("PHP-XSS", i, self.value(a, end), _HTML) or self.text[end:end + 1] != [","]:
                return
            a = end + 1

    def on_exit(self, i: int) -> None:
        if self.text[i + 1:i + 2] == ["("]:
            self.check("PHP-XSS", i, self.arg(self.args(i + 1), 0), _HTML)

    def on_include(self, i: int) -> None:
        if i and self.text[i - 1] in ("->", "::", "function", "?->"):
            return
        name = self.value(i + 1, self.expr_end(i + 1))
        self.check("PHP-INCLUDE", i, name, _PATH)
        if self.project:
            self.project.on_include(self, i, name)
        elif name.text:
            self.included.append(name.text)

    def on_tls(self, i: int) -> None:
        if self.text[i + 1:i + 2] in ([","], ["=>"]) and self.text[i + 2:i + 3] and self.text[i + 2].lower() in ("false", "0"):
            self.report("PHP-TLS", i)

    # -- strings of SQL -- #

    def appended(self, old: _Val, new: _Val) -> _Val:
        self.part = new
        return _concat([old, new])

    def store(self, key: str, value: _Val, declared: str, i: int, end: int) -> None:
        self.assign(key, value)
        added, self.part = self.part or value, None
        if value.built and value.confirmed(_SQL) and _PHP_SQL_TEXT.search(value.text):
            self.unread.setdefault(("PHP-SQLI", value.born), (i, value))
        elif added.built and added.confirmed(_HTML) and _PHP_MARKUP.search(added.text):
            self.unread.setdefault(("PHP-XSS", added.born), (i, added))

    def _sink_sql(self, i: int, args: List[Tuple[int, int]], native: bool) -> None:
        for a, b in args[:3]:
            value = self.value(a, b)
            if value.confirmed(_SQL) and (_PHP_SQL_TEXT.search(value.text) or native and value.text[:1] == "\1"):
                self.report("PHP-SQLI", i, value)
                return

    # -- calls -- #

    def on_call(self, i: int) -> None:
        before = self.fold(self.text[i - 1]) if i else ""
        if before in ("function", "new") or self.budget <= 0:
            return
        name = self.fold(self.text[i]).rpartition("\\")[2]
        method = before in ("->", "::", "?->")
        if _PHP_CHECKS.search(self.text[i]):
            self._apply_guards(i, i + 2)        # validate_file($x); stops the request itself
        if _PHP_SQL_CALL.search(name) and not _PHP_NOT_SQL.search(name) and (method or name not in _PHP_EXECS):
            self._sink_sql(i, self.args(i + 1), bool(_PHP_SQL_NATIVE.match(name)))
        if not method:
            self._sink(name, i)

    def _sink(self, name: str, i: int) -> None:
        if name in _PHP_PATHS:
            self.check("PHP-PATH", i, self.arg(self.args(i + 1), 0), _PATH)
        elif name in _PHP_SINKS:
            getattr(self, _PHP_SINKS[name])(name, i)

    def _sink_exec(self, name: str, i: int) -> None:
        value = self.join_args(i + 1, 0) if name == "create_function" else self.arg(self.args(i + 1), 0)
        self.check("PHP-EXEC", i, value, _SHELL if name in _PHP_EXECS else _CODE)

    def _sink_unserialize(self, name: str, i: int) -> None:
        args = self.args(i + 1)
        if len(args) < 2 or "allowed_classes" not in self.text[args[1][0]:args[1][1]]:
            self.check("PHP-UNSERIALIZE", i, self.arg(args, 0), _CODE)

    def _sink_upload(self, name: str, i: int) -> None:
        if not self.upload_checked:
            self.check("PHP-UPLOAD", i, self.arg(self.args(i + 1), 1), _CODE, origin=_UPLOAD)

    def _sink_print(self, name: str, i: int) -> None:
        if name != "print_r" or len(self.args(i + 1)) < 2:
            self.check("PHP-XSS", i, self.join_args(i + 1, 0), _HTML)

    def _sink_open(self, name: str, i: int) -> None:
        args = self.args(i + 1)
        if name == "curl_setopt":
            if len(args) < 3 or self.text[args[1][0]] != "CURLOPT_URL":
                return
            value = self.value(*args[2])
        else:
            value = self.arg(args, 0)
        if _picks_host(value.text):
            self.check("PHP-SSRF", i, value, _URL)
        elif not name.startswith("curl") and "://" not in value.text.partition("\1")[0]:
            self.check("PHP-PATH", i, value, _PATH)

    def _sink_redirect(self, name: str, i: int) -> None:
        value = self.arg(self.args(i + 1), 0)
        m = _PHP_LOCATION.match(value.text)
        if (m or name == "wp_redirect") and _picks_host(value.text[m.end() if m else 0:]):
            self.check("PHP-REDIRECT", i, value, _URL)


# --------------------------------------------------------------------------- #
# Shell
# --------------------------------------------------------------------------- #

class _Word:
    __slots__ = ("text", "at", "names", "inner", "quoted")

    def __init__(self, at: int):
        self.text, self.at, self.quoted = "", at, False
        self.names: List[str] = []              # variables expanded in it
        self.inner: List["_Command"] = []       # commands substituted into it


class _Command:
    __slots__ = ("words", "fed", "function")

    def __init__(self, fed: bool, function: bool):
        self.words: List[_Word] = []
        self.fed = fed              # reads a download on standard input
        self.function = function


_SH_TOKEN = re.compile(r"""(?sx)
    (?P<space>(?:[ \t\r]|\\\r?\n)+)
  | (?P<newline>\n)
  | (?P<single>\$?'[^']*'?)
  | (?P<dq>\$?")
  | (?P<arith>\$?\(\()
  | (?P<sub>\$\(|[<>]\()
  | (?P<param>\$\{[!\#]?(?P<pname>\w+|[@*?$-])?)
  | (?P<var>\$(?:[^\W\d]\w*|[\d@*\#?$!-]))
  | (?P<heredoc><<-?[ \t]*(?P<hq>\\|["']?)(?P<tag>[\w.!+-]+)["']?)
  | (?P<comment>\#)
  | (?P<define>\(\s*\))
  | (?P<op>;;&|;;|;&|&&|\|\||\|&|<<<|[<>]&|&>|[;&|()])
  | (?P<tick>`)
  | (?P<escape>\\.)
  | (?P<text>[^\s\\'"$`\#;&|()<>]+|.)
""")
_SH_QUOTED = re.compile(r"""(?sx)
    (?P<end>") | (?P<sub>\$\((?!\()) | (?P<param>\$\{[!\#]?(?P<pname>\w+|[@*?$-])?)
  | (?P<var>\$(?:[^\W\d]\w*|[\d@*\#?$!-])) | (?P<tick>`) | (?P<escape>\\.) | (?P<text>[^"$`\\]+|.)
""")
_SH_PARAM = re.compile(r"""(?sx)
    (?P<end>\}) | (?P<sub>\$\((?!\()) | (?P<param>\$\{[!\#]?(?P<pname>\w+|[@*?$-])?) | (?P<dq>")
  | (?P<var>\$(?:[^\W\d]\w*|[\d@*])) | (?P<tick>`) | (?P<escape>\\.) | (?P<text>[^}"$`\\]+|.)
""")
_SH_SKIP = frozenset("if then else elif do while until ! time { } fi done esac".split())
_SH_WRAPPERS = frozenset("sudo doas env command exec nohup builtin nice time xargs stdbuf".split())
_SH_WRAPPER_VALUE = frozenset(("-u", "-g", "-n", "-I", "-L", "-P", "--user"))
_SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "ash"))
_SH_DATA = frozenset("echo printf print grep egrep fgrep sed awk alias test [ [[ log info warn die cat".split())
_SH_ASSIGN = re.compile(r"^([^\W\d]\w*)\+?=")
_SH_DECLARE = frozenset("local export readonly declare typeset".split())
_SH_INPUT = frozenset("1 2 3 4 5 6 7 8 9 @ * QUERY_STRING".split())
_SH_WIDE = re.compile(r"^0?777$|^(?:a|ugo)?\+rwx$|^(?:a|ugo)=rwx$")


class _Context:
    __slots__ = ("mode", "command", "word", "commands", "before", "cases")

    def __init__(self, mode: str, command: _Command, word: Optional[_Word], before: Any = None):
        self.mode = mode                        # "(", "`", '"', "${" or "data"
        self.command, self.word = command, word
        self.commands: List[_Command] = []
        self.before = before
        self.cases = 0                          # open "case" statements, whose patterns end in ")"


class _ShellFlow:
    """Splits a script into commands and checks each one as it ends."""

    def __init__(self, source: SourceFile, text: str, depth: int = 0, found: Any = None):
        self.source, self.src, self.depth = source, text, depth
        self.found: Dict[Tuple[str, int], AgentFinding] = {} if found is None else found
        self.pos = 0
        self.heredocs: List[Tuple[str, bool]] = []
        self.braces: List[bool] = []            # open "{", True where it is a function body
        self.functions = 0
        self.expect_body = False
        self.tainted: Set[str] = set()
        self.locals: List[Set[str]] = [set()]
        self.stack = [_Context("(", self._command(), None)]
        self._no_arith = len(text) + 1
        self._starts = [0]
        if not depth:
            for line in source.lines:
                self._starts.append(self._starts[-1] + len(line) + 1)

    def _command(self, fed: bool = False) -> _Command:
        return _Command(fed, self.functions > 0)

    def run(self) -> List[AgentFinding]:
        size = len(self.src)
        while self.pos < size:
            mode = self.stack[-1].mode
            pattern = _SH_QUOTED if mode == '"' else _SH_PARAM if mode == "${" else _SH_TOKEN
            m = pattern.match(self.src, self.pos)
            if m is None:
                self.pos += 1
                continue
            start, self.pos = self.pos, m.end()
            self._token(self._group(m), m, start)
        while len(self.stack) > 1:
            self._close()
        self._end_command("\n")
        return sorted(self.found.values(), key=lambda f: (f.line, f.rule))

    @staticmethod
    def _group(m) -> str:
        return next(g for g in ("heredoc", "param", m.lastgroup) if m.re.groupindex.get(g) and m[g] is not None)

    def _token(self, group: str, m, start: int) -> None:
        if group == "space":
            self._end_word()
        elif group == "newline":
            self._end_command("\n")
            self._skip_heredocs()
        elif group == "op":
            self._operator(m[0])
        elif group == "end":
            self._close()
        elif group in ("dq", "sub", "param"):
            self._open(group, m, start)
        elif group == "tick":
            self._tick(start)
        elif group == "comment" and self.stack[-1].word is None:
            end = self.src.find("\n", start)
            self.pos = len(self.src) if end < 0 else end
        elif group == "arith":
            self._arithmetic(m[0], start)
        elif group == "heredoc":
            self._end_word()
            self.heredocs.append((m["tag"], m[0].startswith("<<-")))
        elif group == "define":
            context = self.stack[-1]
            self.expect_body = context.word is not None or bool(context.command.words)
            context.word, context.command = None, self._command()
        else:
            self._literal(group, m[0], start)

    def _word(self, start: int) -> _Word:
        context = self.stack[-1]
        if context.word is None:
            context.word = _Word(start)
        return context.word

    def _literal(self, group: str, text: str, start: int) -> None:
        word = self._word(start)
        if group == "var":
            word.names.append(text[1:])
            word.text = self._grown(word.text, "\0")
        elif group == "single":
            word.quoted = True
            word.text = self._grown(word.text, text.lstrip("$").strip("'"))
        else:
            word.text = self._grown(word.text, text[1:] if group == "escape" else text)

    @staticmethod
    def _grown(old: str, new: str) -> str:
        return old if len(old) > 4000 else old + new

    def _open(self, group: str, m, start: int) -> None:
        word = self._word(start)
        if group == "sub":
            word.names.append("")
            self.stack.append(_Context("(", self._command(), None, word))
            return
        if group == "dq":
            word.quoted = True
        else:
            safe = "#" in m[0] or re.match(r"@Q|//?\[\^", self.src[m.end():m.end() + 4])
            word.names.append("" if safe else m["pname"] or "")
        word.text = self._grown(word.text, "" if group == "dq" else "\0")
        # The same word goes on collecting text inside the quotes.
        self.stack.append(_Context('"' if group == "dq" else "${", self.stack[-1].command, word))

    def _close(self) -> None:
        """Leave the innermost quote, parameter or substitution."""
        context = self.stack[-1]
        if context.mode in ("(", "`", "data"):
            self._end_command(")")
            self.stack.pop()
            if context.before is not None:
                context.before.inner += context.commands[:200]
                context.before.text = self._grown(context.before.text, "\0")
        else:
            self.stack.pop()

    def _tick(self, start: int) -> None:
        if self.stack[-1].mode == "`":
            self._close()
        else:
            self._word(start).names.append("")
            self.stack.append(_Context("`", self._command(), None, self._word(start)))

    def _arithmetic(self, text: str, start: int) -> None:
        end = self.src.find("))", self.pos) if start < self._no_arith else -1
        if end < 0:
            self._no_arith = min(self._no_arith, start)
            self.pos = start + len(text) - 1            # read it as "(" or "$("
            if text[0] == "$":
                self._open("sub", None, start)
            else:
                self._operator("(")
            return
        self.pos = end + 2
        self._literal("text", "0", start)

    def _operator(self, op: str) -> None:
        context = self.stack[-1]
        if op == "(":
            data = context.word is not None             # x=(a b) or a glob such as @(a|b)
            self.stack.append(_Context("data" if data else "(", self._command(), None, context.word))
        elif op == ")":
            self._end_word()
            if len(self.stack) > 1 and context.mode in ("(", "data") and not context.cases:
                self._close()
            else:
                context.word, context.command = None, self._command()       # a case pattern
        elif op in ("<<<", ">&", "<&", "&>"):
            self._end_word()
        else:
            self._end_command(op)

    def _skip_heredocs(self) -> None:
        for tag, dedent in self.heredocs:
            while self.pos < len(self.src):
                end = self.src.find("\n", self.pos)
                end = len(self.src) if end < 0 else end
                line = self.src[self.pos:min(end, self.pos + 200)].rstrip("\r")
                self.pos = end + 1
                if (line.lstrip("\t") if dedent else line) == tag:
                    break
        self.heredocs = []

    def _end_word(self) -> None:
        context = self.stack[-1]
        word, context.word = context.word, None
        if word is None or context.mode not in ("(", "`", "data"):
            return
        words = context.command.words
        if not words and not word.quoted and word.text in _SH_SKIP:
            self._brace(word.text)
            context.cases -= word.text == "esac" and context.cases > 0
        elif len(words) < 5000:
            context.cases += not words and word.text == "case"
            words.append(word)

    def _brace(self, text: str) -> None:
        if text == "{":
            self.braces.append(self.expect_body)
            self.functions += self.expect_body
            if self.expect_body:
                self.locals.append(set())
            self.expect_body = False
            self.stack[-1].command.function = self.functions > 0
        elif text == "}" and self.braces and self.braces.pop():
            self.functions -= 1
            self.tainted -= self.locals.pop()

    def _end_command(self, op: str) -> None:
        self._end_word()
        context = self.stack[-1]
        command = context.command
        feeds = False
        if command.words and context.mode != "data":
            context.commands.append(command)
            feeds = command.fed or self._program(command)[0] in ("curl", "wget")
            self._check(command)
        context.command = self._command(feeds and op in ("|", "|&"))

    # -- checks -- #

    def _program(self, command: _Command) -> Tuple[str, List[_Word]]:
        """Name of the program and its arguments, without sudo, env and assignments."""
        words, i = command.words, 0
        while i < len(words):
            text = words[i].text
            name = text.rpartition("/")[2]
            if name in _SH_WRAPPERS:
                i += 1
                while i < len(words) and words[i].text.startswith("-"):
                    i += 2 if words[i].text in _SH_WRAPPER_VALUE else 1
            elif _SH_ASSIGN.match(text) and not words[i].quoted:
                i += 1
            else:
                return name, words[i + 1:]
        return "", []

    def _report(self, rule: str, at: int, confirmed: bool = False) -> None:
        number, spec = bisect_right(self._starts, at), _RULES[rule]
        line = self.source.line_at(number)
        if (rule, number) in self.found or len(line) > _MAX_LINE:
            return
        severity = spec.confirmed if confirmed else spec.dynamic
        self.found[rule, number] = AgentFinding(
            rule, L if self.source.is_test else severity, spec.confirmed_message if confirmed else spec.message,
            self.source.path, number, line[:160], spec.fix, spec.cwe)

    def _check(self, command: _Command) -> None:
        first = command.words[0]
        if first.text == "function" and len(command.words) > 1:
            self.expect_body = True
            if command.words[-1].text == "{":
                self._brace("{")
            return
        self._track(command)
        name, args = self._program(command)
        if not name:
            return
        self._check_mode(name, command)
        if name in _SHELLS:
            self._check_shell(command, first, args)
        elif name not in _SH_DATA:              # docker exec box sh -c '...'
            inner = next((i + 1 for i, w in enumerate(args[:-2]) if w.text.rpartition("/")[2] in _SHELLS), 0)
            if inner and re.match(r"^-[a-z]*c$", args[inner].text):
                self._check_shell(command, first, args[inner:])
        if name in ("eval", "source", "."):
            if any(self._downloads(w) for w in args):
                self._report("SH-PIPE", first.at)
            elif name == "eval":
                self._check_eval(command, first, args)

    def _check_mode(self, name: str, command: _Command) -> None:
        if name in _SH_DATA:
            return
        words = command.words
        for i, word in enumerate(words):
            if word.text.rpartition("/")[2] == "chmod" and not word.quoted:
                mode = next((w for w in words[i + 1:] if not w.text.startswith("-")), None)
                if mode and _SH_WIDE.match(mode.text):
                    self._report("SH-CHMOD", word.at)
                return
            if word.text == "-m" and name in ("mkdir", "install") and i + 1 < len(words):
                if _SH_WIDE.match(words[i + 1].text):
                    self._report("SH-CHMOD", word.at)

    def _downloads(self, word: _Word) -> bool:
        return any(self._program(c)[0] in ("curl", "wget") for c in word.inner)

    def _check_shell(self, command: _Command, first: _Word, args: List[_Word]) -> None:
        flags = [w.text for w in args if w.text[:1] in ("-", "+")]
        code = next((i + 1 for i, w in enumerate(args) if re.match(r"^-[a-z]*c$", w.text)), 0)
        if code:
            for script in args[code:code + 1]:
                self._check_script(command, first, script)
            return
        reads_input = len(flags) == len(args) or any(re.match(r"^-[a-z]*s$", f) for f in flags)
        if (command.fed and reads_input) or (args and not flags and self._downloads(args[0])):
            self._report("SH-PIPE", first.at)

    def _check_script(self, command: _Command, first: _Word, script: _Word) -> None:
        if self._downloads(script):
            self._report("SH-PIPE", first.at)
        elif not self._check_eval(command, first, [script]) and self.depth < 2 and script.text.strip("\0"):
            self._nested(script)

    def _nested(self, script: _Word) -> None:
        """The program text of ``sh -c '...'``."""
        inner = _ShellFlow(self.source, script.text, self.depth + 1, self.found)
        starts = [m.end() for m in re.finditer("\n", script.text)]
        inner._starts = [-1] * (bisect_right(self._starts, script.at) - 1) + [0] + starts
        inner.run()

    def _check_eval(self, command: _Command, first: _Word, args: List[_Word]) -> bool:
        if not any(self._runs_input(w) for w in args):
            return False
        self._report("SH-EVAL", first.at, confirmed=not command.function)
        return True

    def _runs_input(self, word: _Word) -> bool:
        """Input that is more than the name of a variable, as in ``eval "x=\\$$1"``."""
        parts = re.split("\0", word.text)
        for before, name, after in zip(parts, word.names, parts[1:]):
            is_name = before.endswith(("$", "${")) or re.search(r"(?:^|[\s;])\w*$", before) and re.match(r"\w*=", after)
            if not is_name and (name in _SH_INPUT or name in self.tainted):
                return True
        return False

    # -- variables -- #

    def _track(self, command: _Command) -> None:
        words = command.words
        name = words[0].text
        if name in _SH_DECLARE:
            for word in words[1:]:
                self._assignment(word, name == "local" or self.functions > 0 and name in ("declare", "typeset"))
        elif name == "read":
            self.tainted |= {w.text for w in words[1:] if w.text.isidentifier()}
        elif name == "for" and len(words) > 2:
            if any(self._is_input(w) for w in words[3:]):
                self.tainted.add(words[1].text)
        else:
            for word in words:
                if not self._assignment(word, False):
                    break

    def _is_input(self, word: _Word) -> bool:
        return any(n in _SH_INPUT or n in self.tainted for n in word.names)

    def _assignment(self, word: _Word, local: bool) -> bool:
        m = _SH_ASSIGN.match(word.text)
        if not m:
            return False
        if local:
            self.locals[-1].add(m[1])
        if self._is_input(word):
            self.tainted.add(m[1])
        elif "+=" not in m[0]:
            self.tainted.discard(m[1])
        return True


# --------------------------------------------------------------------------- #
# Files and the agent
# --------------------------------------------------------------------------- #

_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte")
_PHP_SUFFIXES = (".php", ".phtml", ".inc")
_SH_SUFFIXES = (".sh", ".bash", ".zsh", ".ksh")
_SHEBANG = re.compile(r"^#!\s*\S*/(?:env\s+(?:-S\s+)?)?(sh|bash|zsh|dash|ksh|node|php)\b")
_SCRIPT_OPEN = re.compile(r"(?i)<script\b[^>]{0,500}>")
_MARKUP_SINK = re.compile(r"\bv-html\s*=\s*\"([^\"\n]{1,300})\"|\{@html\s+([^}\n]{1,300})\}")
_MARKUP_CLEAN = re.compile(r"(?i)saniti[sz]|purif|escape|^\s*(['\"`])[^'\"`$]*\1\s*$")


def _language(source: SourceFile) -> str:
    path = source.path
    if path.endswith(_JS_SUFFIXES):
        return "js"
    if path.endswith(_PHP_SUFFIXES):
        return "php" if path.endswith(".php") or "<?" in source.text else ""
    if path.endswith(_SH_SUFFIXES):
        return "sh"
    m = _SHEBANG.match(source.lines[0]) if "." not in source.name and source.lines else None
    return {"node": "js", "php": "php"}.get(m[1], "sh") if m else ""


def _scripts_only(text: str) -> str:
    """The <script> blocks of a component, everything else blanked, lines kept."""
    out, pos = [], 0
    while True:
        m = _SCRIPT_OPEN.search(text, pos)
        if m is None:
            break
        end = text.find("</script", m.end())
        end = len(text) if end < 0 else end
        out += [re.sub(r"[^\n]", " ", text[pos:m.end()]), text[m.end():end]]
        pos = end
    return "".join(out) + re.sub(r"[^\n]", " ", text[pos:])


def _scan_markup(source: SourceFile) -> List[AgentFinding]:
    spec, out = _RULES["JS-HTML"], []
    for number, line in enumerate(source.lines, 1):
        for m in _MARKUP_SINK.finditer(line[:_MAX_LINE]):
            if not _MARKUP_CLEAN.search(m[1] or m[2]):
                out.append(AgentFinding("JS-HTML", L if source.is_test else spec.dynamic, spec.message, source.path,
                                        number, line.strip()[:160], spec.fix, spec.cwe))
                break
    return out


def _is_component(source: SourceFile) -> bool:
    return source.path.endswith((".vue", ".svelte"))


def flow_for(source: SourceFile) -> Optional[_Flow]:
    """A walker for a JavaScript, TypeScript or PHP file."""
    language = _language(source)
    if language == "php":
        return _PhpFlow(source, _PhpLexer(source.text).lex())
    if language != "js":
        return None
    component = _is_component(source)
    typescript = component or source.path.endswith((".ts", ".tsx", ".mts", ".cts"))
    jsx = source.path.endswith((".js", ".jsx", ".tsx", ".mjs", ".cjs"))
    text = _scripts_only(source.text) if component else source.text
    return _JsFlow(source, _JsLexer(text, jsx, typescript).lex())


def _scan(source: SourceFile) -> Tuple[List[AgentFinding], bool, Optional[_Flow]]:
    if _language(source) == "sh":
        return _ShellFlow(source, source.text).run(), False, None
    flow = flow_for(source)
    if flow is None:
        return [], False, None
    return flow.run() + (_scan_markup(source) if _is_component(source) else []), flow.budget <= 0, flow


def scan_polyglot(source: SourceFile) -> Tuple[List[AgentFinding], bool]:
    """Findings for one file, and whether the work limit cut the analysis short."""
    return _scan(source)[:2]


class PolyglotSecurityAgent(Agent):
    name = "polyglot-security"
    team = "security"
    description = "JavaScript/TypeScript, PHP and shell: injection, followed from request input to the call"

    def _targets(self, ctx: AgentContext) -> List[SourceFile]:
        return [f for f in ctx.files if ".min." not in f.name and _language(f)]

    def skip_reason(self, ctx):
        return None if self._targets(ctx) else "no JavaScript, PHP or shell files"

    def run(self, ctx: AgentContext) -> AgentOutput:
        from .web_flow import WebFlow           # it is built on the classes above
        out, sources = AgentOutput(), self._targets(ctx)
        web = WebFlow(sources)
        for source in sources:
            try:
                findings, cut_short, flow = _scan(source)
                web.add(source, flow)
            except RecursionError:              # must not cost the findings of the other files
                findings, cut_short = [], True
            out.findings += findings
            if cut_short:
                out.notes.append(f"{source.path} is too tangled to follow completely; it was scanned in part")
        out.findings += web.finish(out.findings)
        out.notes += web.notes
        return out
