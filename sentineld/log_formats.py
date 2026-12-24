"""
Reading what the Common/Combined pattern in :mod:`~sentineld.log_analyzer` does not
cover: JSON access logs, times in several notations, and client addresses behind proxies.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# "METHOD target HTTP/x" — the target may hold raw spaces when a client sends them.
_REQUEST = re.compile(r"(?P<method>[A-Za-z]+)\s+(?P<path>\S.*)$")
_PROTOCOL = re.compile(r"HTTP/[\d.]+$")
_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"
_ISO = re.compile(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,](\d{1,9}))?\s*(?:([zZ])|([+-]\d\d):?(\d\d))?$")

# Names are compared in lower case and without punctuation, best source first: nginx
# (whose names are up to the administrator), Caddy, Traefik and Cloudflare Logpush.
_IP = ("clientip", "remoteaddr", "remoteip", "clienthost", "clientaddr", "srcip", "ip")
_FORWARDED = ("httpxforwardedfor", "xforwardedfor", "requestxforwardedfor", "xff")
_LINE = ("request", "requestline")
_TARGET = ("requesturi", "clientrequesturi", "requestpath", "uri", "url", "path", "clientrequestpath")
_QUERY = ("args", "querystring", "query")
_METHOD = ("requestmethod", "clientrequestmethod", "method")
_STATUS = ("status", "statuscode", "downstreamstatus", "edgeresponsestatus", "responsecode", "responsestatus")
_SIZE = ("bodybytessent", "bytessent", "downstreamcontentsize", "edgeresponsebytes", "responsesize", "size", "bytes")
_AGENT = ("httpuseragent", "useragent", "requestuseragent", "clientrequestuseragent", "agent", "ua")
_REFERER = ("httpreferer", "referer", "requestreferer", "clientrequestreferer", "httpreferrer", "referrer")
_TIME = ("timeiso8601", "timestamp", "time", "timelocal", "ts", "msec", "startutc", "startlocal",
         "edgestarttimestamp", "datetime", "date")


# --------------------------------------------------------------------------- #
# Pieces
# --------------------------------------------------------------------------- #

def parse_time(value: Any) -> Optional[datetime]:
    """Apache's notation, ISO 8601, or seconds/ms/µs/ns since 1970. None if it is none of them."""
    text = str(value).strip()
    try:
        return datetime.strptime(text, _TIME_FMT)
    except ValueError:
        pass
    m = _ISO.match(text)
    try:
        if m:                   # Python 3.9 reads neither "Z", "+0300" nor nanoseconds
            zone = "+00:00" if m[4] or not m[5] else f"{m[5]}:{m[6]}"
            return datetime.fromisoformat(f"{m[1]}T{m[2]}.{(m[3] or '')[:6]:0<6}{zone}")
        seconds = float(text)
        for _ in range(3):
            if seconds > 1e11:  # a year past 5000: the unit is smaller than a second
                seconds /= 1000
        return datetime.fromtimestamp(seconds, timezone.utc) if seconds > 0 else None
    except (ValueError, OverflowError, OSError):
        return None


def split_request(request: str) -> Tuple[str, str]:
    """(method, target) of a request line; the method is '' if it is not valid HTTP."""
    m = _REQUEST.match(request)
    return (m["method"], _PROTOCOL.sub("", m["path"]).rstrip()) if m else ("", request)


# --------------------------------------------------------------------------- #
# Client addresses
# --------------------------------------------------------------------------- #

def parse_networks(items: Iterable[str]) -> List[Network]:
    """Addresses and CIDR ranges. Raises ValueError for anything else."""
    return [ipaddress.ip_network(item.strip(), strict=False) for item in items]


def _bare(text: str) -> str:
    """An address without port, brackets or quotes."""
    text = text.strip().strip('"')
    m = re.match(r"\[([^\]]*)\](?::\d+)?$", text) or re.match(r"([\d.]+):\d+$", text)
    return m[1] if m else text


@functools.lru_cache(maxsize=4096)
def _address(text: str):
    try:
        ip = ipaddress.ip_address(_bare(text))
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def client_address(peer: str, forwarded: str, trusted: Sequence[Network]) -> str:
    """
    The address that reached the first trusted proxy.

    Each proxy appends the address it saw, so only the right-hand end was written by
    our own machines. Whatever is further left can be invented by the client, and is
    never used: it would let an attacker pose as someone else.
    """
    def is_ours(ip) -> bool:
        return any(ip.version == net.version and ip in net for net in trusted)

    ip = _address(peer)
    if ip is None or not is_ours(ip):
        return peer
    best = peer
    for hop in reversed(forwarded.split(",")):
        ip = _address(hop)
        if ip is None:
            break
        best = str(ip)
        if not is_ours(ip):
            break
    return best


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #

def _load(line: str) -> Optional[dict]:
    try:
        data = json.loads(line, strict=False)
    except (ValueError, RecursionError):
        # nginx without "escape=json" writes a quote as \x22, which is not JSON. Such a
        # line must not go unread: any client can cause one.
        fixed = re.sub(r"\\(?:x([0-9A-Fa-f]{2})|(.))", lambda m: "\\u00" + m[1] if m[1] else m[0], line)
        try:
            data = json.loads(fixed, strict=False)
        except (ValueError, RecursionError):
            return None
    return data if isinstance(data, dict) else None


def _text(value: Any) -> str:
    if isinstance(value, list):                 # Caddy lists the values of a header
        return ", ".join(map(_text, value))
    return value if isinstance(value, str) else "" if value is None else str(value)


def _number(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _names(data: dict) -> Dict[str, Any]:
    return {re.sub(r"[\W_]", "", str(k)).lower(): v for k, v in data.items() if v is not None}


def _fields(data: dict) -> Dict[str, Any]:
    out = _names(data)
    request = out.get("request")
    if isinstance(request, dict):               # Caddy
        inner = _names(request)
        headers = inner.pop("headers", None)
        del out["request"]
        out.update(inner)
        out.update({"http" + k: v for k, v in _names(headers).items()} if isinstance(headers, dict) else {})
    return out


def _target(fields: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """(method, target), or None if this record is not about a request."""
    def first(names):
        return next((_text(fields[n]) for n in names if n in fields), None)

    method, line = first(_METHOD), first(_LINE)
    # nginx's $uri is decoded, rewritten and lacks the query, so the request line is better.
    target = first(_TARGET[:2])
    if not target and line is not None:         # also a request nginx could not parse
        return split_request(line)
    if target is None:
        target = first(_TARGET[2:])
        if target is None:
            return None
        query = first(_QUERY)
        if query and query != "-" and "?" not in target:
            target += "?" + query.lstrip("?")
    target = re.sub(r"^https?://[^/?#]*", "", target)       # $scheme://$host$request_uri
    # "-": the log does not record methods, which says nothing about the request.
    return method or (split_request(line)[0] if line else "") or "-", target


def parse_json(line: str) -> Optional[Dict[str, Any]]:
    """The parts of one JSON access-log line, or None if it is not one."""
    data = _load(line)
    fields = _fields(data) if data else {}

    def first(names):
        return next((fields[n] for n in names if n in fields), None)

    ip = next((a for a in (_bare(_text(fields.get(n))) for n in _IP) if a not in ("", "-")), "")
    request, status = _target(fields), _number(first(_STATUS))
    if not ip or request is None or status is None:
        return None
    agent = first(_AGENT)
    return {
        "ip": ip, "time": parse_time(first(_TIME)), "method": request[0], "path": request[1],
        "status": status, "size": _number(first(_SIZE)) or 0, "referer": _text(first(_REFERER)),
        "ua": None if agent is None else _text(agent), "forwarded": _text(first(_FORWARDED)),
    }
