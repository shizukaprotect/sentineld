"""
Access logs in a format of your own, described the way the server's configuration does.

    sentineld logs access.log --log-format '$remote_addr [$time_local] $host "$request" $status $request_time'
    sentineld logs access.log --log-format '%v %h %u %t "%r" %>s %D'

The first is the text of Nginx's ``log_format``, the second that of Apache's ``LogFormat``.

A visitor chooses much of what is in a line, such as the user name, and may put in what
separates the fields. So a line is taken apart twice, from the left and from the right, by
looking for the text between the fields. The true separators lie between the two results, so
where these agree, they are certain. From there it goes on over fields that only the server
writes. What remains is still searched for attacks, but no status, time or address is taken
from it. No regular expression is made from the format, so no line is slow.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Optional, Tuple, Union

from .log_formats import W3CReader, parse_time, split_request

_NGINX = re.compile(r"\$(?:\{(\w+)\}|(\w+))")
_APACHE = re.compile(r"%(?:(?P<percent>%)|(?:!?\d{3}(?:,\d{3})*)?[<>]?(?:\{(?P<name>[^}]*)\})?[<>]?(?P<letter>\^F[UB]|\^t[io]|[A-Za-z]))")
_CONFIG_ESCAPE = re.compile(r"\\([\"'\\tnr])")
_LOG_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|(.))", re.DOTALL)
_CONTROL = {"t": "\t", "n": "\n", "r": "\r", "b": "\b", "v": "\v", "f": "\f"}
_SHORTHANDS = {"%F": "%Y-%m-%d", "%T": "%H:%M:%S", "%R": "%H:%M", "%D": "%m/%d/%y", "%e": "%d"}
_SAMPLE = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
_CLF_TIME = "%d/%b/%Y:%H:%M:%S %z"


class _Field(NamedTuple):
    kind: str = ""              # what it is good for; "" if nothing here needs it
    rank: int = 0               # of two fields for the same thing, the lower one is used
    fixed: bool = False         # written by the server alone, and without the separator in it
    strptime: str = ""          # how a time is written, if not in a way that parse_time knows
    sample: str = ""            # a time as it looks in the log: it may hold the separator
    word: bool = False          # a visitor's, but without spaces: the server refuses those
    with_host: bool = False     # the target starts with the name of the site

    def ends_at_first(self, separator: str) -> bool:
        return self.fixed or self.word and separator[0].isspace()

    def starts_at_last(self, separator: str) -> bool:
        return self.fixed or self.word and separator[-1].isspace()


_NGINX_FIELDS = {
    "remote_addr": _Field("ip", 0, True), "realip_remote_addr": _Field("ip", 1, True),
    "proxy_protocol_addr": _Field("ip", 2, True),
    "time_local": _Field("time", 0, True, sample=_SAMPLE.strftime(_CLF_TIME)), "time_iso8601": _Field("time", 0, True),
    "msec": _Field("time", 1, True),
    "request": _Field("request"), "request_method": _Field("method", word=True), "request_uri": _Field("target", 0),
    "uri": _Field("target", 1), "document_uri": _Field("target", 1), "is_args": _Field("is_args"),
    "args": _Field("query"), "query_string": _Field("query"),
    "status": _Field("status", 0, True), "body_bytes_sent": _Field("size", 0, True), "bytes_sent": _Field("size", 1, True),
    "http_referer": _Field("referer"), "http_user_agent": _Field("ua"), "http_x_forwarded_for": _Field("forwarded", 0),
    "proxy_add_x_forwarded_for": _Field("forwarded", 1), "host": _Field("host", word=True), "http_host": _Field("host"),
    "server_name": _Field("host", 0, True),
    **{name: _Field(fixed=True) for name in (
        "remote_port", "server_addr", "server_port", "server_protocol", "scheme", "https", "request_time", "request_length",
        "request_id", "connection", "connection_requests", "connection_time", "pid", "hostname", "pipe", "gzip_ratio",
        "ssl_protocol", "ssl_cipher", "ssl_session_reused", "nginx_version")},
}
_APACHE_FIELDS = {
    "a": _Field("ip", 0, True), "h": _Field("ip", 1, True), "r": _Field("request"), "m": _Field("method", word=True),
    "U": _Field("target", 1), "q": _Field("query"), "s": _Field("status", 0, True), "b": _Field("size", 0, True),
    "B": _Field("size", 0, True), "O": _Field("size", 1, True), "v": _Field("host", 0, True), "V": _Field("host", word=True),
    **{letter: _Field(fixed=True) for letter in "ADHIkLpPRSTX"},
    **{letter: _Field() for letter in ("l", "u", "f", "C", "e", "i", "n", "o", "x", "c", "^FU", "^FB", "^ti", "^to")},
}
_APACHE_HEADERS = {"referer": _Field("referer"), "user-agent": _Field("ua"), "x-forwarded-for": _Field("forwarded"),
                   "host": _Field("host")}
_CLF = _Field("time", 0, True, sample=_SAMPLE.strftime(_CLF_TIME))


def _apache_field(m: "re.Match[str]") -> List[Union[str, _Field]]:
    name, letter = m["name"], m["letter"]
    if m["percent"]:
        return ["%"]
    if letter == "t":
        return _apache_time(name)
    if letter == "i" and name:
        return [_APACHE_HEADERS.get(name.lower(), _Field())]
    if letter == "a" and name == "c":           # who connected, which may be a proxy
        return [_Field("ip", 2, True)]
    if letter not in _APACHE_FIELDS:
        raise ValueError(f"the log format has {m[0]!r}, which Apache does not know")
    return [_APACHE_FIELDS[letter]]


def _apache_time(name: Optional[str]) -> List[Union[str, _Field]]:
    name = re.sub(r"^(?:begin|end):?", "", name or "")
    if not name:
        return ["[", _CLF, "]"]
    if name in ("sec", "msec", "usec"):
        return [_Field("time", 0, True)]
    if name in ("msec_frac", "usec_frac"):
        return [_Field(fixed=True)]
    layout = re.sub(r"%[FTRDe]", lambda m: _SHORTHANDS[m[0]], name)
    return [_Field("time", 0, True, layout, _SAMPLE.strftime(layout))]


def _pieces(text: str) -> List[Union[str, _Field]]:
    """The fields of a format and the text around them, in order."""
    nginx = _NGINX.search(text) is not None
    out: List[Union[str, _Field]] = []
    at = 0
    for m in (_NGINX if nginx else _APACHE).finditer(text):
        out.append(_plain(text[at:m.start()]))
        # Variables that somebody defined are fine: they are read over.
        out += [_NGINX_FIELDS.get(m[1] or m[2], _Field())] if nginx else _apache_field(m)
        at = m.end()
    return [*out, _plain(text[at:])]


def _plain(text: str) -> str:
    return _CONFIG_ESCAPE.sub(lambda m: _CONTROL.get(m[1], m[1]), text)


def _join(left: _Field, right: _Field) -> _Field:
    """Two fields with nothing in between, such as ``$host$request_uri`` or ``%U%q``: they are one."""
    if left.kind == "host" and right.kind == "target":
        return right._replace(with_host=True)
    if left.kind == "target" and right.kind in ("is_args", "query"):
        return left
    raise ValueError("the log format has two fields with nothing in between, so nobody can tell where one ends")


class LineFormat(W3CReader):
    """Reads lines in the format *text*. Raises :class:`ValueError` if that cannot work."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self._fields: List[_Field] = []
        self._between = [""]                    # the text before each field, and after the last one
        for piece in _pieces(text.strip()):
            if isinstance(piece, str):
                self._between[-1] += piece
            elif self._fields and not self._between[-1]:
                self._fields[-1] = _join(self._fields[-1], piece)
            else:
                self._fields.append(piece)
                self._between.append("")
        kinds = {f.kind for f in self._fields}
        for needed, names in (({"ip"}, "client's address ($remote_addr, or %h or %a)"), ({"status"}, "status ($status, or %>s)"),
                              ({"request", "target"}, "request ($request or $request_uri, or %r or %U%q)")):
            if not needed & kinds:
                raise ValueError(f"the log format lacks the {names}")
        count = len(self._fields)
        # How often a separator stands in the time next to it.
        self._inside_left = [0] + [self._fields[i - 1].sample.count(self._between[i]) for i in range(1, count)]
        self._inside_right = [0] + [self._fields[i].sample.count(self._between[i]) for i in range(1, count)]

    def reads(self, text: str) -> bool:
        return True

    def parse(self, text: str) -> Optional[Dict[str, Any]]:
        """The parts of one line, or None if it is not in this format."""
        # Servers escape quotes in what a visitor sent. If a line makes no sense that way, this one does not.
        spans = self._spans(text, True) or self._spans(text, False)
        if spans is None:
            return None
        values: Dict[str, Tuple[int, _Field, str, bool]] = {}
        for field, (start, end, certain) in zip(self._fields, spans):
            if field.kind and (field.kind not in values or field.rank < values[field.kind][0]):
                values[field.kind] = field.rank, field, text[start:end], certain
        return _read(values)

    def _spans(self, text: str, escaped: bool) -> Optional[List[Tuple[int, int, bool]]]:
        """(start, end, whether that is certain) of each field."""
        between, count, ending = self._between, len(self._fields), self._between[-1].rstrip()
        first, last = len(between[0]), len(text) - len(ending)
        if first > last or not text.startswith(between[0]) or not text.endswith(ending):
            return None

        # Where each separator starts, at the earliest and at the latest.
        early, late = [0] * count + [last], [0] * count + [last]
        for i in range(count - 1):
            early[i + 1] = self._after(text, i, early[i], last, escaped)
            if early[i + 1] < 0:
                return None
        for i in range(count - 1, 0, -1):
            late[i] = self._before(text, i, late[i + 1], first, escaped)
            if late[i] < early[i]:
                return None
        self._settle(text, early, late, escaped)
        spans = [(early[i] + len(between[i]), late[i + 1], early[i] == late[i] and early[i + 1] == late[i + 1])
                 for i in range(count)]
        return spans if all(0 <= start <= end for start, end, _ in spans) else None

    def _after(self, text: str, i: int, at: int, last: int, escaped: bool) -> int:
        """The first place for separator i + 1, if separator i is at *at*."""
        return _find(text, self._between[i + 1], at + len(self._between[i]), last, self._inside_left[i + 1], escaped)

    def _before(self, text: str, i: int, at: int, first: int, escaped: bool) -> int:
        """The last place for separator i, if separator i + 1 is at *at*."""
        return _find_last(text, self._between[i], first, at, self._inside_right[i], escaped)

    def _settle(self, text: str, early: List[int], late: List[int], escaped: bool) -> None:
        """Go on from the certain places, over fields that cannot hold what stands next to them."""
        count = len(self._fields)
        for i in range(count - 1):
            if early[i] == late[i] and early[i + 1] < late[i + 1] and self._fields[i].ends_at_first(self._between[i + 1]):
                early[i + 1] = late[i + 1] = self._after(text, i, early[i], late[count], escaped)
        for i in range(count - 1, 0, -1):
            if early[i + 1] == late[i + 1] and early[i] < late[i] and self._fields[i].starts_at_last(self._between[i]):
                early[i] = late[i] = self._before(text, i, late[i + 1], 0, escaped)


def _is_escaped(text: str, at: int) -> bool:
    start = at
    while start > 0 and text[start - 1] == "\\":
        start -= 1
    return (at - start) % 2 == 1


def _find(text: str, what: str, start: int, end: int, skip: int, escaped: bool) -> int:
    check = escaped and what[0] == '"'
    at = text.find(what, start, end)
    while at >= 0 and (skip or check and _is_escaped(text, at)):
        skip -= skip > 0
        at = text.find(what, at + 1, end)
    return at


def _find_last(text: str, what: str, start: int, end: int, skip: int, escaped: bool) -> int:
    check = escaped and what[0] == '"'
    at = text.rfind(what, start, end)
    while at >= 0 and (skip or check and _is_escaped(text, at)):
        skip -= skip > 0
        at = text.rfind(what, start, at + len(what) - 1)
    return at


def _unescape(value: str) -> str:
    return _LOG_ESCAPE.sub(lambda m: chr(int(m[1], 16)) if m[1] else _CONTROL.get(m[2], m[2]), value)


def _read(values: Dict[str, Tuple[int, _Field, str, bool]]) -> Optional[Dict[str, Any]]:
    def sure(kind: str) -> str:
        """A value that a visitor cannot have made up, or ""."""
        _, _, value, certain = values.get(kind, (0, None, "", False))
        return value if certain else ""

    def text(kind: str) -> str:
        return _unescape(values[kind][2]) if kind in values else ""

    ip, status = sure("ip") or "-", sure("status")
    if re.search(r"\s|^\d*$", ip) or status and not re.match(r"\d{3}$", status, re.ASCII):
        return None
    method, path = _request(values, text)
    size = sure("size")
    return {"ip": ip, "time": _time(values["time"][1], sure("time")) if "time" in values else None, "method": method,
            "path": path, "status": int(status or 0), "size": int(size) if size.isdecimal() else 0,
            "referer": text("referer"), "ua": text("ua") if "ua" in values else None, "forwarded": text("forwarded")}


def _request(values: Dict[str, Tuple[int, _Field, str, bool]], text) -> Tuple[str, str]:
    if "request" in values:
        return split_request(text("request"))
    path, query = text("target"), text("query").lstrip("?")
    if values["target"][1].with_host:
        path = re.sub(r"^[^/?]*", "", path)
    if query not in ("", "-") and "?" not in path:
        path += "?" + query
    # "-": the log does not record it, which says nothing about the request.
    return (text("method").split() or ["-"])[0], path


def _time(field: _Field, value: str) -> Optional[datetime]:
    if not field.strptime:
        return parse_time(value)
    try:
        time = datetime.strptime(value, field.strptime)
        return time if time.tzinfo else time.astimezone()       # the server's zone; most likely this one
    except (ValueError, OverflowError, OSError):
        return None
