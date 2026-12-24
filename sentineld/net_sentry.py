"""
Passive network sentry — a lightweight honeypot-style listener.

It binds a set of ports that your real services do NOT use, and records every
inbound connection attempt. Because nothing legitimate should ever connect to an
unused port, any connection is a strong signal of a port scan or probe.

The sentry is deliberately passive and safe:
  - It sends an optional, static decoy banner, then closes the connection.
  - It never connects outward, never executes anything, never retaliates.
  - Each hit is handed to a callback (log it, alert, feed a blocklist, ...).

Example:

    from sentineld import NetSentry

    def on_hit(event):
        print("probe:", event["src_ip"], "->", event["port"])

    # The default, 127.0.0.1, only sees this machine.
    sentry = NetSentry(ports=[23, 2323, 3389], on_event=on_hit, bind_host="0.0.0.0")
    sentry.start()
    ...
    sentry.stop()
"""

from __future__ import annotations

import socket
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Iterable, List, Optional

# Static decoy banners keyed by port. Purely cosmetic; make a scanner think a
# service exists. These are plain strings — no service is actually implemented.
_DEFAULT_BANNERS = {
    21: b"220 FTP Server ready\r\n",
    22: b"SSH-2.0-OpenSSH_8.2p1\r\n",
    23: b"\xff\xfd\x18Login: ",
    25: b"220 mail ESMTP\r\n",
    80: b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n",
    110: b"+OK POP3 ready\r\n",
    3306: b"\x4a\x00\x00\x00\x0a",  # truncated MySQL greeting
}


class NetSentry:
    """
    Bind decoy ports and report inbound connections.

    Parameters:
      ports      : iterable of TCP ports to listen on.
      on_event   : callback invoked with a dict per connection:
                   {time, src_ip, src_port, port, banner_sent}.
      bind_host  : interface to bind (default 127.0.0.1 — loopback only;
                   pass 0.0.0.0 explicitly to listen on all interfaces).
      banners    : {port: bytes} overriding/extending the defaults; pass {} to
                   send nothing.
      backlog    : listen backlog per socket.
      max_events : how many recent events to keep in memory; offenders() still
                   counts every connection.
    """

    def __init__(
        self,
        ports: Iterable[int],
        on_event: Optional[Callable[[dict], None]] = None,
        bind_host: str = "127.0.0.1",
        banners: Optional[dict] = None,
        backlog: int = 16,
        max_events: int = 10_000,
    ):
        self.ports = list(dict.fromkeys(int(p) for p in ports))
        self.on_event = on_event
        self.bind_host = bind_host
        self.banners = dict(_DEFAULT_BANNERS)
        if banners is not None:
            self.banners = dict(banners)
        self.backlog = backlog

        self._threads: List[threading.Thread] = []
        self._socks: List[socket.socket] = []
        self._running = False
        self.max_events = max(1, max_events)
        self.events: List[dict] = []
        self.total_events = 0
        self._counts: dict = {}
        self._lock = threading.Lock()

    # -- lifecycle --------------------------------------------------------- #

    def start(self) -> List[int]:
        """Start listeners. Returns the ports that bound successfully."""
        self._running = True
        bound: List[int] = []
        for port in self.ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((self.bind_host, port))
                s.listen(self.backlog)
                s.settimeout(1.0)
                port = s.getsockname()[1]   # resolves port 0 to the real one
            except (OSError, OverflowError):
                # Port in use, not permitted or out of range — skip it, keep the rest.
                s.close()
                continue
            self._socks.append(s)
            t = threading.Thread(target=self._serve, args=(s, port), daemon=True)
            t.start()
            self._threads.append(t)
            bound.append(port)
        return bound

    def stop(self) -> None:
        self._running = False
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        for t in self._threads:
            t.join(timeout=2)
        self._threads.clear()
        self._socks.clear()

    def __enter__(self) -> "NetSentry":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    # -- internals --------------------------------------------------------- #

    def _serve(self, sock: socket.socket, port: int) -> None:
        while self._running:
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if sock.fileno() < 0:
                    break           # closed by stop()
                time.sleep(0.1)     # e.g. out of file descriptors; try again
                continue
            with conn:
                conn.settimeout(2.0)   # a stalled client must not block the port
                banner = self.banners.get(port)
                sent = False
                if banner:
                    try:
                        conn.sendall(banner)
                        sent = True
                    except OSError:
                        pass
                self._record(port, addr, sent)

    def _record(self, port: int, addr, banner_sent: bool) -> None:
        event = {
            "time": datetime.now(timezone.utc).isoformat(),
            "src_ip": addr[0],
            "src_port": addr[1],
            "port": port,
            "banner_sent": banner_sent,
        }
        with self._lock:
            self.events.append(event)
            if len(self.events) > self.max_events:
                del self.events[0]
            self.total_events += 1
            self._counts[addr[0]] = self._counts.get(addr[0], 0) + 1
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:
                # A failing callback must never take the sentry down.
                pass

    # -- reporting --------------------------------------------------------- #

    def offenders(self) -> dict:
        """Return {src_ip: hit_count} across every connection seen."""
        with self._lock:
            counts = dict(self._counts)
        return dict(sorted(counts.items(), key=lambda t: t[1], reverse=True))
