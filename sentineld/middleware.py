"""
Watching the requests of a Python web app from the inside.

    from sentineld.middleware import ASGIMiddleware, WSGIMiddleware

    app.wsgi_app = WSGIMiddleware(app.wsgi_app)                     # Flask
    application = WSGIMiddleware(get_wsgi_application())            # Django, in wsgi.py
    app.add_middleware(ASGIMiddleware)                              # FastAPI, Starlette

A request with a finding of *min_severity* or above is written to the "sentineld" logger,
or handed to *on_event*. No request is ever blocked or changed, and no answer either; there is
no option for it.

  - The body is copied while the app reads it, up to *max_body* bytes. Nothing is read ahead,
    so streaming, chunked uploads and disconnects behave as without this module. What the app
    does not read is not seen.
  - The scan runs in a thread of its own. When requests arrive faster than they can be
    scanned, *max_waiting* of them wait and others are let through unseen, which is logged.
  - An error in here or in *on_event* is logged and goes no further.

Each request is judged by itself. Bursts and password guessing show in the access log, see
:mod:`sentineld.live`. WebSocket and lifespan traffic passes untouched.

An event names the page, the attack and the fields that carried it, but none of the values:
these can hold passwords, cookies and tokens. The path is there, so a token in it is too.
"""

from __future__ import annotations

import inspect
import json
import logging
import os
import queue
import re
import threading
import time
import weakref
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, Iterator, List, NamedTuple, Optional, Tuple
from urllib.parse import quote, unquote_plus

from .agents.reporting import printable
from .exceptions import IgnoreList
from .log_formats import client_address, parse_networks
from .scoring import DEFAULT_SENSITIVITY, check_settings, score_findings
from .signatures import Finding, Severity, scan_payload, scan_request

Event = Dict[str, Any]

_LOG = logging.getLogger("sentineld")
_MAX_TARGET = 16_384
_MAX_HEADERS = 65_536           # characters, names and values together
_MAX_PARTS = 1_000
_MAX_FIELDS = 200               # looked at to name the field that carried an attack
_BODILESS = ("GET", "HEAD", "OPTIONS", "TRACE", "DELETE")


# --------------------------------------------------------------------------- #
# From a body to text
# --------------------------------------------------------------------------- #

# Python knows many more, some of which take very long to decode.
_CHARSET = re.compile(r"utf[-_]?(?:7|8|16|32)(?:[-_]?[bl]e)?|us-ascii|latin-?1|koi8-[ru]|big5|gbk|gb2312|gb18030|"
                      r"shift[-_]jis|euc-(?:jp|kr)|(?:iso-?8859-|windows-|cp|ibm)\d{1,5}", re.IGNORECASE)
_PARAMETER = r'(?:^|[;\s]){}\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;\s]*))'
_CHARSET_OF = re.compile(_PARAMETER.format("charset"), re.IGNORECASE)
_BOUNDARY_OF = re.compile(_PARAMETER.format("boundary"), re.IGNORECASE)
_NAME_OF = re.compile(_PARAMETER.format("name"), re.IGNORECASE)
_FILENAME_OF = re.compile(_PARAMETER.format(r"filename\*?"), re.IGNORECASE)
_DISPOSITION = re.compile(r"^content-disposition\s*:(.*(?:\r?\n[ \t].*)*)", re.IGNORECASE | re.MULTILINE)
_BLANK_LINE = re.compile(rb"\r?\n\r?\n")
_BINARY = re.compile(r"[\x00-\x08\x0e-\x1a\x1c-\x1f]")


def _parameter(rx: "re.Pattern[str]", header: str) -> Optional[str]:
    m = rx.search(header)
    return None if m is None else m[2] if m[1] is None else m[1]


def _decode(body: bytes, charset: str) -> str:
    if _CHARSET.fullmatch(charset):
        try:
            return body.decode(charset, "replace")
        except LookupError:
            pass
    return body.decode("utf-8", "replace")


def _multipart(body: bytes, boundary: str, charset: str) -> str:
    """The fields of a form as JSON, which the scanner reads value by value. Of an uploaded
    file only its name is kept."""
    mark = re.compile(rb"(?:^|\n)--" + re.escape(boundary.encode("latin-1", "replace")))
    fields: List[Dict[str, str]] = []
    for part in mark.split(body, _MAX_PARTS)[1:]:
        head, *rest = _BLANK_LINE.split(part, 1)
        if not rest:
            continue
        m = _DISPOSITION.search(_decode(head, charset))
        about = m[1] if m else ""
        name, filename = _parameter(_NAME_OF, about) or "", _parameter(_FILENAME_OF, about)
        value = _decode(rest[0], charset).rstrip("\r\n") if filename is None else f'filename="{filename}"'
        fields.append({name: value})
    return json.dumps(fields, ensure_ascii=False) if fields else ""


def body_text(body: bytes, content_type: str = "", content_encoding: str = "") -> str:
    """What there is to scan in a request body; "" for images, archives and other binary data."""
    if not body or content_encoding.strip().lower() not in ("", "identity"):
        return ""
    kind = content_type.partition(";")[0].strip().lower()
    charset = _parameter(_CHARSET_OF, content_type) or "utf-8"
    if kind.startswith("multipart/"):
        boundary = _parameter(_BOUNDARY_OF, content_type)
        fields = _multipart(body, boundary, charset) if boundary else ""
        if fields:
            return fields
    if kind == "application/x-www-form-urlencoded":     # a line break here is part of a value
        return _decode(body, charset).strip().replace("\r", "%0D").replace("\n", "%0A")
    if kind == "application/json" or kind.endswith("+json"):
        return body.decode(json.detect_encoding(body), "replace")
    text = _decode(body, charset)
    if kind.startswith("text/") or kind == "application/xml" or kind.endswith("+xml"):
        return text
    # Not named, or not by a name that says enough: some apps read JSON whatever it is called.
    return "" if _BINARY.search(text) or text[:-1].count("\ufffd") else text


def _json_fields(text: str) -> List[Tuple[str, str]]:
    try:
        todo = [("", json.loads(text))]
    except (ValueError, RecursionError):
        return []
    fields = []
    while todo:
        name, node = todo.pop()
        if isinstance(node, str):
            fields.append((name, node))
        elif isinstance(node, dict):
            todo.extend(node.items())
        elif isinstance(node, list):
            todo.extend((name, item) for item in node)
    return fields


def _fields(text: str) -> List[Tuple[str, str]]:
    """The named values of a query, a form or a JSON document."""
    if text.lstrip()[:1] in ("{", "["):
        return _json_fields(text)
    pairs = (part.partition("=") for part in text.split("&"))
    return [(unquote_plus(name), value) for name, eq, value in pairs if eq]


# In free text, what stands before a "=" is no name and may be private.
_NAME = re.compile(r"[\w.$:\[\]-]{1,60}")
# A session number in the path, as in /page;jsessionid=1A2B
_PATH_PARAMETER = re.compile(r"(?:;|%3B)[^/]*", re.IGNORECASE)


def _carriers(text: str) -> Dict[Tuple[str, str], List[str]]:
    """Technique -> the names of the fields that show it by themselves."""
    found: Dict[Tuple[str, str], List[str]] = {}
    worth = ((name, value) for name, value in _fields(text) if _NAME.fullmatch(name) and not value.isalnum())
    for (name, value), _ in zip(worth, range(_MAX_FIELDS)):
        for f in scan_payload(value):
            names = found.setdefault((f.category, f.technique), [])
            if len(names) < 3 and name not in names:
                names.append(name)
    return found


# --------------------------------------------------------------------------- #
# One request
# --------------------------------------------------------------------------- #

class _Request(NamedTuple):
    method: str
    target: str
    headers: Dict[str, str]     # names like User-Agent
    peer: str
    body: bytes = b""


def _collect(pairs: Iterable[Tuple[str, str]]) -> Dict[str, str]:
    """Headers by name, with those sent twice joined, up to a limit."""
    headers: Dict[str, str] = {}
    left = _MAX_HEADERS
    for name, value in pairs:
        left -= len(name) + len(value)
        if left < 0:
            break
        name = name.replace("_", "-").title()
        headers[name] = f"{headers[name]}, {value}" if name in headers else value
    return headers


def _text(value: Any) -> str:
    """Header text the way it was meant: servers hand its bytes on as Latin-1."""
    raw = bytes(value) if isinstance(value, (bytes, bytearray)) else str(value).encode("latin-1", "replace")
    return raw.decode("utf-8", "replace")


def _from_environ(environ: Dict[str, Any]) -> _Request:
    raw = str(environ.get("RAW_URI") or environ.get("REQUEST_URI") or "")
    if raw.startswith("/"):
        target = raw
    else:                       # only the decoded path is left
        path = str(environ.get("SCRIPT_NAME", "")) + str(environ.get("PATH_INFO", ""))
        query = str(environ.get("QUERY_STRING", ""))
        target = quote(path.encode("latin-1", "replace")) + (f"?{query}" if query else "")
    pairs = [(k[5:], _text(v)) for k, v in environ.items() if k.startswith("HTTP_")]
    pairs += [(k, _text(environ[k])) for k in ("CONTENT_TYPE", "CONTENT_LENGTH") if environ.get(k)]
    return _Request(str(environ.get("REQUEST_METHOD", "")), _text(target[:_MAX_TARGET]), _collect(pairs),
                    str(environ.get("REMOTE_ADDR") or ""))


def _from_scope(scope: Dict[str, Any]) -> _Request:
    raw = scope.get("raw_path")
    path = _text(raw).partition("?")[0] if raw else quote(str(scope.get("path", "")), errors="replace")
    query = _text(scope.get("query_string") or b"")
    client = scope.get("client")
    return _Request(str(scope.get("method", "")), (path + (f"?{query}" if query else ""))[:_MAX_TARGET],
                    _collect((_text(k), _text(v)) for k, v in scope.get("headers") or ()),
                    str(client[0] or "") if client else "")


class _Copy:
    """What the app has read of one request so far. It is handed over once, as soon as
    there is nothing more to wait for."""

    def __init__(self, request: _Request, limit: int, hand_over: Callable[[_Request], None]):
        self._request, self._limit, self._hand_over = request, limit, hand_over
        self._body = bytearray()
        length = request.headers.get("Content-Length", "").strip()
        chunked = "Transfer-Encoding" in request.headers
        self._length = int(length) if length.isdecimal() and len(length) < 19 and not chunked else None
        self.open = True
        if limit < 1 or self._length == 0 or (
                request.method in _BODILESS and self._length is None and not chunked):
            self.finish()

    def add(self, data: Any) -> None:
        if self.open and data:
            self._body += data[:self._limit - len(self._body)]
            if len(self._body) >= min(self._limit, self._length or self._limit):
                self.finish()

    def finish(self) -> None:
        if self.open:
            self.open = False
            self._hand_over(self._request._replace(body=bytes(self._body)))


# --------------------------------------------------------------------------- #
# What both middlewares share
# --------------------------------------------------------------------------- #

class _Middleware:
    """
    Parameters:
      app             : the application to watch.
      on_event        : called with each event, a dictionary, instead of writing to the log. It
                        runs in the scanning thread, so it may take its time; it is no coroutine.
      min_severity    : the least severity worth an event.
      max_body        : bytes of a body to look at; 0 leaves bodies out.
      trusted_proxies : addresses or ranges of your own proxies, as for the logs. The word
                        "unix" stands for a proxy that connects over a Unix socket.
      ignore          : an :class:`~sentineld.exceptions.IgnoreList` of known harmless hits.
      score_threshold : also judge the request as a whole, see :mod:`sentineld.scoring`.
      max_waiting     : requests that may wait for their scan.
      background      : False scans within the request, for servers that run no threads.
    """

    def __init__(self, app: Any, on_event: Optional[Callable[[Event], Any]] = None, *,
                 min_severity: Severity = Severity.MEDIUM, max_body: int = 65_536,
                 trusted_proxies: Iterable[str] = (), ignore: Optional[IgnoreList] = None,
                 score_threshold: Optional[int] = None, sensitivity: int = DEFAULT_SENSITIVITY,
                 max_waiting: int = 100, background: bool = True):
        if inspect.iscoroutinefunction(on_event):
            raise TypeError("on_event must be an ordinary function, not a coroutine")
        if score_threshold is not None:
            check_settings(score_threshold, sensitivity)
        proxies = [trusted_proxies] if isinstance(trusted_proxies, str) else list(trusted_proxies)
        self.app = app
        self._on_event = _write if on_event is None else on_event
        self._min_severity, self._max_body = min_severity, max_body
        self._over_socket = "unix" in proxies
        self._proxies = parse_networks(p for p in proxies if p != "unix")
        self._ignore = ignore
        self._score_threshold, self._sensitivity = score_threshold, sensitivity
        self._max_waiting, self._background = max(1, max_waiting), background
        self.dropped = 0        # requests that were let through unseen
        self.errors = 0         # in here or in on_event
        self._told: Dict[str, float] = {}
        self._start_over()
        if hasattr(os, "register_at_fork"):     # servers fork; a thread does not come along
            this = weakref.WeakMethod(self._start_over)
            os.register_at_fork(after_in_child=lambda: (this() or (lambda: None))())

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until every request so far was scanned; False if that took too long."""
        waiting = self._waiting
        with waiting.all_tasks_done:
            return waiting.all_tasks_done.wait_for(lambda: not waiting.unfinished_tasks, timeout)

    # -- within the request: quick, and never raising ----------------------- #

    def _start_over(self) -> None:
        self._waiting: "queue.Queue[_Request]" = queue.Queue(self._max_waiting)
        self._starting = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    def _guarded(self, step: Callable[..., Any], *args: Any) -> Any:
        try:
            return step(*args)
        except Exception as exc:
            self._failed("a request was not scanned", exc)
            return None

    def _begin(self, read: Callable[[Dict[str, Any]], _Request], source: Dict[str, Any]) -> _Copy:
        return _Copy(read(source), self._max_body, self._hand_over)

    def _hand_over(self, request: _Request) -> None:
        if not self._background:
            self._scan(request)
            return
        try:
            self._waiting.put_nowait(request)
        except queue.Full:
            self.dropped += 1
            self._tell("dropped", f"too many requests to scan them all; {self.dropped} let through unseen so far")
        with self._starting:
            if self._thread is None or not self._thread.is_alive():
                thread = threading.Thread(target=self._work, args=(self._waiting,), name="sentineld", daemon=True)
                thread.start()
                self._thread = thread

    def _failed(self, what: str, exc: Exception, trace: bool = False) -> None:
        self.errors += 1
        self._tell(what, f"{what}: {type(exc).__name__} ({self.errors} error(s) so far)", exc if trace else None)

    def _tell(self, topic: str, text: str, exc: Optional[Exception] = None) -> None:
        """At most once a minute: trouble comes with every request."""
        now = time.monotonic()
        if topic not in self._told or now - self._told[topic] >= 60:
            self._told[topic] = now
            _LOG.error("sentineld: %s", text, exc_info=exc)

    # -- in the scanning thread --------------------------------------------- #

    def _work(self, waiting: "queue.Queue[_Request]") -> None:
        while True:
            request = waiting.get()
            try:
                self._guarded(self._scan, request)
            finally:
                waiting.task_done()

    def _scan(self, request: _Request) -> None:
        headers = request.headers
        text = body_text(request.body, headers.get("Content-Type", ""), headers.get("Content-Encoding", ""))
        findings = scan_request(request.method, request.target, headers, text, self._ignore)
        findings += self._judge(findings, request.target)
        findings = [f for f in findings if f.severity >= self._min_severity]
        if not findings:
            return
        event = self._event(request, text, findings)
        try:
            self._on_event(event)
        except Exception as exc:
            self._failed("on_event failed", exc, trace=True)

    def _judge(self, findings: List[Finding], target: str) -> List[Finding]:
        if self._score_threshold is None or not findings:
            return []
        score = score_findings(findings, self._score_threshold, self._sensitivity)
        if not score.reached:
            return []
        verdict = [Finding("score", "request_score", Severity.HIGH,
                           f"Request scored {score.points} of {score.threshold}: {', '.join(score.counted)}.",
                           where="request")]
        return self._ignore.keep(verdict, target) if self._ignore else verdict

    def _client(self, request: _Request) -> str:
        forwarded, peer, proxies = request.headers.get("X-Forwarded-For", ""), request.peer, self._proxies
        if not peer and self._over_socket:
            peer, proxies = "127.0.0.1", [*proxies, *parse_networks(["127.0.0.1"])]
        return (client_address(peer, forwarded, proxies) if forwarded and proxies else request.peer) or "-"

    def _event(self, request: _Request, text: str, findings: List[Finding]) -> Event:
        path, _, query = request.target.partition("?")
        places = {f.where for f in findings}
        carriers = {where: _carriers(given) for where, given in (("path", query), ("body", text)) if where in places}
        return {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "severity": max(f.severity for f in findings).name,
            "ip": printable(self._client(request))[:60],
            "method": printable(request.method)[:20],
            "path": printable(_PATH_PARAMETER.sub("", path)[:200]),
            "findings": [{
                "severity": f.severity.name, "category": f.category, "technique": f.technique,
                "description": f.description, "where": printable(f.where[:60]),
                "params": carriers.get(f.where, {}).get((f.category, f.technique), []),
            } for f in sorted(findings, key=lambda f: f.severity, reverse=True)],
        }


def _write(event: Event) -> None:
    """The event as one line of the log; the whole of it is the record's ``sentineld`` attribute."""
    found = ", ".join(f"{f['category']}/{f['technique']} ({' '.join([f['where'], *f['params']])})"
                      for f in event["findings"])
    _LOG.warning("%s", f"{event['severity']} {event['ip']} {event['method']} {event['path']}: {found}",
                 extra={"sentineld": event})


# --------------------------------------------------------------------------- #
# WSGI
# --------------------------------------------------------------------------- #

class _Input:
    """``wsgi.input`` that remembers what was read from it."""

    def __init__(self, stream: Any, seen: Callable[[Any], None]):
        self._stream, self._seen = stream, seen

    def _noted(self, data: Any) -> Any:
        self._seen(data)
        return data

    def read(self, *args: Any) -> Any:
        return self._noted(self._stream.read(*args))

    def readline(self, *args: Any) -> Any:
        return self._noted(self._stream.readline(*args))

    def readlines(self, *args: Any) -> Any:
        lines = self._stream.readlines(*args)
        self._seen(b"".join(lines))
        return lines

    def __iter__(self) -> Iterator[Any]:
        return map(self._noted, self._stream)

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._stream, name)     # a server may offer more than it has to
        if name == "read1":
            return lambda *args: self._noted(value(*args))
        if name == "readinto":
            def readinto(buffer: Any) -> Any:
                size = value(buffer)
                self._seen(bytes(memoryview(buffer)[:size or 0]))
                return size
            return readinto
        return value


class _Answer:
    """The app's answer while it is still being made, and may still read the request."""

    def __init__(self, answer: Any, finish: Callable[[], None]):
        self._answer, self._finish = answer, finish

    def __iter__(self) -> Iterator[Any]:
        return iter(self._answer)

    def close(self) -> None:
        try:
            if hasattr(self._answer, "close"):
                self._answer.close()
        finally:
            self._finish()


class WSGIMiddleware(_Middleware):
    __doc__ = "Watches a WSGI app, such as Flask or Django.\n" + (_Middleware.__doc__ or "")

    def __call__(self, environ: Dict[str, Any], start_response: Callable[..., Any]) -> Any:
        copy = self._guarded(self._begin, _from_environ, environ)
        if copy is None or not copy.open:
            return self.app(environ, start_response)
        if environ.get("wsgi.input") is not None:
            environ["wsgi.input"] = _Input(environ["wsgi.input"], lambda data: self._guarded(copy.add, data))

        def finish() -> None:
            self._guarded(copy.finish)
        try:
            answer = self.app(environ, start_response)
        except BaseException:
            finish()
            raise
        if copy.open and not isinstance(answer, (list, tuple, _file_wrapper(environ))):
            return _Answer(answer, finish)
        finish()
        return answer


def _file_wrapper(environ: Dict[str, Any]) -> Any:
    """The server's own class for sending files, which it must get back as it is."""
    wrapper = environ.get("wsgi.file_wrapper")
    return wrapper if isinstance(wrapper, type) else ()


# --------------------------------------------------------------------------- #
# ASGI
# --------------------------------------------------------------------------- #

class ASGIMiddleware(_Middleware):
    __doc__ = "Watches an ASGI app, such as FastAPI, Starlette or Django.\n" + (_Middleware.__doc__ or "")

    async def __call__(self, scope: Dict[str, Any], receive: Callable[[], Any], send: Callable[[Any], Any]) -> Any:
        copy = self._guarded(self._begin, _from_scope, scope) if scope.get("type") == "http" else None
        if copy is None or not copy.open:
            return await self.app(scope, receive, send)

        def note(message: Dict[str, Any]) -> None:
            if message.get("type") == "http.request":
                copy.add(message.get("body"))
            if message.get("type") != "http.request" or not message.get("more_body"):
                copy.finish()

        async def watched() -> Any:
            message = await receive()
            self._guarded(note, message)
            return message
        try:
            return await self.app(scope, watched, send)
        finally:
            self._guarded(copy.finish)
