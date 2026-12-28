"""
Your own traffic, on a page that only you can open.

``sentineld panel`` serves one page on this machine. It has a button; until that is
pressed no log is read. Then the page shows the web server's access log as it grows,
with the alerts of :class:`~sentineld.live.LiveAnalyzer`.

Who can see it:

  - The server listens on 127.0.0.1 and nowhere else. There is no option to change that.
  - The link holds a random key, new on every start. Without it the server returns no
    traffic, so other users of the machine and other web sites get nothing.
  - Nothing is sent anywhere, and nothing is written to disk.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, Optional

from .live import LiveAnalyzer, _was_replaced, heading_before, read_written

USUAL_LOGS = (
    "/var/log/nginx/access.log",
    "/var/log/apache2/access.log",
    "/var/log/httpd/access_log",
    "/var/log/caddy/access.log",
    "/opt/homebrew/var/log/nginx/access.log",
    "/usr/local/var/log/nginx/access.log",
)
_FIRST_READ = 1_000_000         # bytes of history shown when the button is pressed
_MAX_READ = 4_000_000           # bytes per update after that
_MAX_BODY = 1_000


def find_log(candidates: Iterable[str] = USUAL_LOGS) -> Optional[str]:
    """The first of the usual access logs that exists, or None."""
    return next((p for p in candidates if os.path.isfile(p)), None)


class Traffic:
    """The recent lines of one log and their alerts. Reads only when asked to."""

    def __init__(self, path: str, trusted_proxies: Iterable[str] = (), log_format: Optional[str] = None):
        self.path = path
        self._live = LiveAnalyzer(trusted_proxies=list(trusted_proxies), log_format=log_format)
        self._lock = threading.Lock()
        self._file: Any = None
        self._rest = b""
        self._count = self._alert_count = 0
        self._partial = False           # the log is longer than what was read
        self._lines: Deque[Dict[str, Any]] = deque(maxlen=300)
        self._alerts: Deque[Dict[str, Any]] = deque(maxlen=300)

    def since(self, number: int) -> Dict[str, Any]:
        """Read what was added to the log; return what came after line *number*."""
        with self._lock:
            self._read()
            return {
                "log": self.path, "last": self._count, "partial": self._partial,
                "parsed": self._live.parsed_lines, "unparsed": self._live.unparsed_lines,
                "alert_count": self._alert_count,
                "lines": [x for x in self._lines if x["n"] > number],
                "alerts": [x for x in self._alerts if x["n"] > number],
            }

    def close(self) -> None:
        with self._lock:
            if self._file:
                self._file.close()
                self._file = None

    def _read(self) -> None:
        if self._file is None:
            self._file = open(self.path, "rb")
            start = os.fstat(self._file.fileno()).st_size - _FIRST_READ
            if start > 0:
                self._file.seek(start)
                self._file.readline()   # most likely cut in half
                self._live.feed(heading_before(self._file))
                self._partial = True
        self._take(read_written(self._file, _MAX_READ))
        if _was_replaced(self.path, self._file):
            fresh = open(self.path, "rb")
            self._take(read_written(self._file, _MAX_READ) + (b"\n" if self._rest else b""))
            self._file.close()
            self._file, self._rest = fresh, b""
            self._take(read_written(self._file, _MAX_READ))

    def _take(self, data: bytes) -> None:
        *lines, self._rest = (self._rest + data).split(b"\n")
        if len(self._rest) > _MAX_READ:
            self._rest = b""
        for raw in lines:
            text = raw.decode("utf-8", "replace")
            if not text.strip():
                continue
            self._count += 1
            alerts = self._live.feed(text)
            self._alert_count += len(alerts)
            self._lines.append({"n": self._count, "text": text[:1000], "hit": bool(alerts)})
            self._alerts.extend({"n": self._count, **a} for a in alerts)


class Panel(ThreadingHTTPServer):
    """The page and its data, for this machine only."""

    daemon_threads = True
    allow_reuse_address = os.name != "nt"       # there it would let another program share the port

    def __init__(self, log: Optional[str] = None, port: int = 0, trusted_proxies: Iterable[str] = (),
                 log_format: Optional[str] = None):
        self.key = secrets.token_urlsafe(24)
        self.traffic = Traffic(log, trusted_proxies, log_format) if log else None
        self.page = Path(__file__).with_name("panel.html").read_text(encoding="utf-8")
        super().__init__(("127.0.0.1", port), _Handler)

    @property
    def url(self) -> str:
        # After "#", so that the key never appears in a request line.
        return f"http://127.0.0.1:{self.server_address[1]}/#{self.key}"

    def server_close(self) -> None:
        super().server_close()
        if self.traffic:
            self.traffic.close()


class _Handler(BaseHTTPRequestHandler):
    server: Panel
    timeout = 10

    def do_GET(self) -> None:
        if not self._local():
            return self._json(403, {"error": "host"})
        if self.path != "/":
            return self._json(404, {"error": "path"})
        nonce = secrets.token_urlsafe(16)
        self._send(200, "text/html; charset=utf-8", self.server.page.replace("{nonce}", nonce).encode(),
                   f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                   "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

    def do_POST(self) -> None:
        if not self._local():
            return self._json(403, {"error": "host"})
        given = self.headers.get("Authorization", "").encode("utf-8", "replace")
        if not hmac.compare_digest(given, f"Bearer {self.server.key}".encode()):
            return self._json(401, {"error": "key"})
        if self.path != "/traffic":
            return self._json(404, {"error": "path"})
        try:
            size = int(self.headers.get("Content-Length", ""))
            if not 0 < size <= _MAX_BODY:
                raise ValueError
            number = json.loads(self.rfile.read(size))["since"]
            if type(number) is not int:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self._json(400, {"error": "request"})
        if self.server.traffic is None:
            return self._json(200, {"error": "no_log"})
        try:
            self._json(200, self.server.traffic.since(number))
        except PermissionError:
            self._json(200, {"error": "permission", "log": self.server.traffic.path})
        except OSError:
            self._json(200, {"error": "unreadable", "log": self.server.traffic.path})

    def _local(self) -> bool:
        """False for a web site whose name was pointed at 127.0.0.1 (DNS rebinding)."""
        port = self.server.server_address[1]
        return self.headers.get("Host", "").lower() in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _json(self, status: int, data: Dict[str, Any]) -> None:
        self._send(status, "application/json", json.dumps(data).encode(), "default-src 'none'")

    def _send(self, status: int, kind: str, body: bytes, policy: str) -> None:
        self.send_response(status)
        for name, value in (("Content-Type", kind), ("Content-Length", str(len(body))),
                            ("Content-Security-Policy", policy), ("Cache-Control", "no-store"),
                            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass
