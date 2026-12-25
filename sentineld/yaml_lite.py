"""
The part of YAML that detection rules use, read with the standard library alone.

Block and inline lists and maps, comments, quoted and plain scalars, text that runs
over several lines, and ``---`` between documents. Anchors, aliases, tags and the
like raise :class:`YamlError`: a rule that cannot be read must not be half-read.
"""

from __future__ import annotations

import re
from typing import Any, List, Tuple

_KEY = re.compile(r"""((?:'(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[^\s'"#\[\]{},&*!|>%@`-][^#]*?|-[^\s#][^#]*?))\s*:(?:\s+|$)""")
_INT = re.compile(r"[-+]?(?:0|[1-9][0-9]*)")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v",
            " ": " ", '"': '"', "/": "/", "\\": "\\"}
_MAX_DEPTH = 50


class YamlError(ValueError):
    """The text is not in the supported part of YAML."""


def _strip_comment(text: str) -> str:
    """Drop a comment, unless its '#' is inside quotes or a word."""
    quote, i = "", 0
    inline = re.match(r"(?:- +)*(?:[^\[{\"']*: +)?[\[{]", text)      # there, a quote may follow any delimiter
    while i < len(text):
        c = text[i]
        if quote:
            if (c == "\\" and quote == '"') or (c == "'" == quote and text[i + 1:i + 2] == "'"):
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"" and (text[:i].rstrip()[-1:] in ("", "-", ":") or (inline and text[i - 1] in " [{,:")):
            quote = c
        elif c == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _escape(m) -> str:
    if m[1]:
        return chr(int(m[1][1:], 16))
    if m[2] not in _ESCAPES:
        raise YamlError(f"unknown escape \\{m[2]}")
    return _ESCAPES[m[2]]


def _quoted(text: str) -> str:
    body = text[1:-1]
    if text[0] == "'":
        return body.replace("''", "'")
    return re.sub(r"\\(?:(x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4})|(.))", _escape, body)


def _plain(text: str) -> Any:
    if text in ("", "~", "null", "Null", "NULL"):
        return None
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    if text[0] in "&*!%@`|>":
        raise YamlError(f"unsupported syntax: {text[:40]}")
    return int(text) if _INT.fullmatch(text) else text


def _closed(text: str) -> bool:
    """Whether a quoted scalar ends in this text."""
    body = re.sub(r"''", "", text[1:]) if text[0] == "'" else re.sub(r"\\.", "", text[1:])
    return body.endswith(text[0])


class _Inline:
    """[a, 'b', {c: d}]"""

    _TOKEN = re.compile(r"""\s*('(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[\[\]{},]|:(?=\s)|(?:[^\s,\[\]{}:]|:(?!\s)|\s(?![\s,\]}]))+)\s*""")

    def __init__(self, text: str):
        self._tokens: List[str] = []
        pos = 0
        while pos < len(text):
            m = self._TOKEN.match(text, pos)
            if not m:
                raise YamlError(f"cannot read {text[:40]}")
            self._tokens.append(m[1])
            pos = m.end()

    def _next(self) -> str:
        if not self._tokens:
            raise YamlError("inline list or map is not closed")
        return self._tokens.pop(0)

    def value(self, depth: int = 0) -> Any:
        if depth > _MAX_DEPTH:
            raise YamlError("nested too deeply")
        token = self._next()
        if token == "[":
            return self._items(depth)
        if token == "{":
            return self._pairs(depth)
        return _quoted(token) if token[0] in "'\"" else _plain(token.strip())

    def _items(self, depth: int) -> list:
        out: list = []
        while self._tokens and self._tokens[0] != "]":
            out.append(self.value(depth + 1))
            if self._tokens and self._tokens[0] == ",":
                self._next()
        self._next()
        return out

    def _pairs(self, depth: int) -> dict:
        out: dict = {}
        while self._tokens and self._tokens[0] != "}":
            key = self.value(depth + 1)
            if isinstance(key, (list, dict)):
                raise YamlError("a list or map cannot be a key")
            if self._next() != ":":
                raise YamlError("expected ':' in inline map")
            out[key] = self.value(depth + 1)
            if self._tokens and self._tokens[0] == ",":
                self._next()
        self._next()
        return out

    def whole(self) -> Any:
        value = self.value()
        if self._tokens:
            raise YamlError("text after an inline list or map")
        return value


class _Reader:
    def __init__(self, lines: List[str]):
        self.lines, self.pos = lines, 0

    def peek(self) -> Tuple[int, str]:
        """(indent, text) of the next line that holds something; indent -1 at the end."""
        while self.pos < len(self.lines):
            line = self.lines[self.pos]
            text = line.strip()
            if text and not text.startswith("#"):
                if "\t" in line[:len(line) - len(line.lstrip())]:
                    raise YamlError("tab used for indentation")
                return len(line) - len(line.lstrip()), _strip_comment(text)
            self.pos += 1
        return -1, ""

    def block(self, indent: int, depth: int = 0) -> Any:
        if depth > _MAX_DEPTH:
            raise YamlError("nested too deeply")
        _, text = self.peek()
        if text == "-" or text.startswith("- "):
            return self._list(indent, depth)
        if _KEY.match(text):
            return self._map(indent, depth)
        self.pos += 1
        return self._scalar(text, indent - 1, depth)

    def _list(self, indent: int, depth: int) -> list:
        out = []
        while True:
            at, text = self.peek()
            if at != indent or not (text == "-" or text.startswith("- ")):
                break
            rest = text[1:].lstrip()
            if rest and (_KEY.match(rest) or rest == "-" or rest.startswith("- ")):
                # "- a: 1" opens a block of its own, two or more columns further in.
                line = self.lines[self.pos]
                inner = indent + len(text) - len(rest)
                self.lines[self.pos] = " " * inner + line[inner:]
                out.append(self.block(inner, depth + 1))
            else:
                self.pos += 1
                out.append(self._scalar(rest, indent, depth))
        return out

    def _map(self, indent: int, depth: int) -> dict:
        out: dict = {}
        while True:
            at, text = self.peek()
            m = _KEY.match(text) if at == indent else None
            if not m:
                break
            key = _quoted(m[1]) if m[1][0] in "'\"" else m[1]
            if key in out:
                raise YamlError(f"{key!r} is given twice")
            self.pos += 1
            out[key] = self._scalar(text[m.end():], indent, depth, in_map=True)
        return out

    def _scalar(self, text: str, indent: int, depth: int, in_map: bool = False) -> Any:
        """The value after a key or a dash on a line indented by *indent*."""
        if not text:
            at, following = self.peek()
            # A list may start in the same column as the key it belongs to.
            if at > indent or (in_map and at == indent and (following == "-" or following.startswith("- "))):
                return self.block(at, depth + 1)
            return None
        if re.fullmatch(r"[|>][+-]?", text):
            return self._text_block(text, indent)
        if text[0] in "[{":
            return self._inline(text)
        if text[0] in "'\"":
            return self._quote(text)
        while self.peek()[0] > indent:
            text += " " + self.peek()[1]
            self.pos += 1
        return _plain(text)

    def _inline(self, text: str) -> Any:
        end = "]" if text[0] == "[" else "}"
        while not text.endswith(end) and self.peek()[0] >= 0:
            text += " " + self.peek()[1]
            self.pos += 1
        return _Inline(text).whole()

    def _quote(self, text: str) -> str:
        while len(text) < 2 or not _closed(text):
            if self.pos >= len(self.lines):
                raise YamlError("a quote is not closed")
            text += " " + self.lines[self.pos].strip()
            self.pos += 1
        return _quoted(text)

    def _text_block(self, style: str, indent: int) -> str:
        body: List[str] = []
        while self.pos < len(self.lines):
            line = self.lines[self.pos]
            if line.strip() and len(line) - len(line.lstrip()) <= indent:
                break
            body.append(line)
            self.pos += 1
        margin = min((len(b) - len(b.lstrip()) for b in body if b.strip()), default=0)
        text = "\n".join(b[margin:].rstrip() if not b.strip() else b[margin:] for b in body).rstrip("\n")
        if style[0] == ">":
            text = re.sub(r"(?<!\n)\n(?!\n)", " ", text)
        return text if style.endswith("-") or not text else text + "\n"


def load_all(text: str) -> List[Any]:
    """Every document in *text*. Raises :class:`YamlError` for anything not understood."""
    documents: List[List[str]] = [[]]
    for line in text.lstrip("\ufeff").splitlines():
        if line.rstrip() == "---" or line.startswith("--- "):
            if _strip_comment(line[3:].strip()):
                raise YamlError("text after '---' is not supported")
            documents.append([])
        elif line.rstrip() == "...":
            continue
        else:
            documents[-1].append(line)
    out = []
    for lines in documents:
        reader = _Reader(lines)
        indent, _ = reader.peek()
        if indent < 0:
            continue
        out.append(reader.block(indent))
        if reader.peek()[0] >= 0:
            raise YamlError(f"cannot read line {reader.pos + 1}: {reader.peek()[1][:60]}")
    return out
