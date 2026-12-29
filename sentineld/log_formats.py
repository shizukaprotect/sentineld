"""
Reading what the Common/Combined pattern in :mod:`~sentineld.log_analyzer` does not
cover: JSON access logs, IIS, CloudFront and AWS load balancers, times in several notations,
and client addresses behind proxies. Other text formats are in :mod:`~sentineld.text_formats`.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from urllib.parse import unquote, unquote_plus

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# "METHOD target HTTP/x" — the target may hold raw spaces when a client sends them.
_REQUEST = re.compile(r"(?P<method>[A-Za-z]+)\s+(?P<path>\S.*)$")
_PROTOCOL = re.compile(r"HTTP/[\d.]+$")
_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"
_LOCAL_TIME = re.compile(r"\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d\.\d{1,6}$", re.ASCII)
_ISO = re.compile(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,](\d{1,9}))?\s*(?:([zZ])|([+-]\d\d):?(\d\d))?$")

# Names are compared in lower case and without punctuation, best source first: nginx (whose names
# are up to the administrator), Caddy, Traefik, Envoy, Cloudflare Logpush, Akamai DataStream, Fastly,
# Google Cloud, Azure and AWS API Gateway.
# "clientIp" of Azure Front Door is what X-Forwarded-For claims; "socketIp" is who connected.
_IP = ("socketip", "clientip", "remoteaddr", "remoteip", "clienthost", "clientaddr", "srcip", "ip", "cliip",
       "downstreamremoteaddress")
_FORWARDED = ("httpxforwardedfor", "xforwardedfor", "requestxforwardedfor", "xff")
_LINE = ("request", "requestline")
_ROUTE = "routekey"         # "GET /items": an HTTP API of AWS logs only this unless told otherwise
_FULL_TARGET = ("originalrequesturiwithargs", "requesturi", "clientrequesturi", "requesturl")
_TARGET = ("requestpath", "uri", "url", "path", "clientrequestpath", "reqpath", "resourcepath")
_QUERY = ("args", "querystring", "query", "requestquery", "querystr")
_METHOD = ("requestmethod", "clientrequestmethod", "method", "httpmethod", "reqmethod")
_STATUS = ("status", "statuscode", "downstreamstatus", "edgeresponsestatus", "responsecode", "responsestatus",
           "httpstatus", "httpstatuscode", "response")
_SIZE = ("bodybytessent", "bytessent", "downstreamcontentsize", "edgeresponsebytes", "responsesize", "size", "bytes",
         "responsebodysize", "responselength", "sentbytes", "responsebytes", "responsebodybytes", "totalbytes")
_AGENT = ("httpuseragent", "useragent", "requestuseragent", "clientrequestuseragent", "agent", "ua")
_REFERER = ("httpreferer", "referer", "requestreferer", "clientrequestreferer", "httpreferrer", "referrer")
_TIME = ("timeiso8601", "timestamp", "time", "timelocal", "ts", "msec", "startutc", "startlocal",
         "edgestarttimestamp", "datetime", "date", "starttime", "timegenerated", "reqtimesec", "requesttimeepoch")
# Some logs keep the request in an object of its own: Caddy, Google Cloud, Azure.
_INNER = ("request", "httprequest", "properties")
# Headers that the log names after what the visitor sent. The others could pass for a field.
_HEADERS = ("useragent", "referer", "referrer", "xforwardedfor")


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
        if _LOCAL_TIME.match(text):             # HAProxy names no zone; most likely the log is read where it was written
            return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S.%f").astimezone()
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


def bare_address(text: str) -> str:
    """An address without port, brackets or quotes."""
    text = text.strip().strip('"')
    m = re.match(r"\[([^\]]*)\](?::\d+)?$", text) or re.match(r"([\d.]+):\d+$", text)
    return m[1] if m else text


@functools.lru_cache(maxsize=4096)
def _address(text: str):
    try:
        ip = ipaddress.ip_address(bare_address(text))
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def is_address(text: str) -> bool:
    """Whether this is an IP address, also with a port."""
    return _address(text) is not None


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


def _name(key: Any) -> str:
    return re.sub(r"[\W_]", "", str(key)).lower()


def _names(data: dict) -> Dict[str, Any]:
    return {_name(k): v for k, v in data.items() if v is not None}


def _fields(data: dict) -> Dict[str, Any]:
    if "DownstreamStatus" in data:              # Traefik: "request_Status" is a header that somebody sent
        data = {k: v for k, v in data.items() if k[:8] != "request_" or _name(k[8:]) in _HEADERS}
    out = _names(data)
    for name in _INNER:
        if isinstance(out.get(name), dict):
            inner = _names(out.pop(name))
            headers = inner.pop("headers", None)
            out.update(inner)
            if isinstance(headers, dict):
                out.update({"http" + k: v for k, v in _names(headers).items() if k in _HEADERS})
            break
    return out


def _target(fields: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """(method, target), or None if this record is not about a request."""
    def first(names):
        return next((_text(fields[n]) for n in names if n in fields), None)

    method, line = first(_METHOD), first(_LINE)
    # nginx's $uri is decoded, rewritten and lacks the query, so the request line is better.
    target = first(_FULL_TARGET)
    if not target and line is not None:         # also a request nginx could not parse
        return split_request(line)
    if target is None:
        target = first(_TARGET)
    if target is None and _ROUTE in fields:
        return split_request(_text(fields[_ROUTE]))
    if target is None:
        return None
    query = first(_QUERY)
    if query and query != "-" and "?" not in target:
        target += "?" + query.lstrip("?")
    target = re.sub(r"^https?://[^/?#]*", "", target)       # $scheme://$host$request_uri
    # "-": the log does not record methods, which says nothing about the request.
    return method or (split_request(line)[0] if line else "") or "-", target


def _visitor_headers(agent: Any, referer: str, encoded: bool) -> Tuple[Optional[str], str]:
    """(user agent or None if the log has none, referrer). Akamai encodes both."""
    text = None if agent is None else _text(agent)
    return (text and unquote_plus(text), unquote(referer)) if encoded else (text, referer)


def parse_json(line: str) -> Optional[Dict[str, Any]]:
    """The parts of one JSON access-log line, or None if it is not one."""
    data = _load(line)
    fields = _fields(data) if data else {}

    def first(names):
        return next((fields[n] for n in names if n in fields), None)

    if "cip" in fields and "csuristem" in fields:       # CloudFront can write its columns as JSON
        return _w3c_parts({k: _text(v) for k, v in fields.items()})
    ip = next((a for a in (bare_address(_text(fields.get(n))) for n in _IP) if a not in ("", "-")), "")
    request, status = _target(fields), _number(first(_STATUS))
    if not ip or request is None or status is None:
        return None
    agent, referer = _visitor_headers(first(_AGENT), _text(first(_REFERER)), encoded="cliip" in fields)
    time = first(_TIME)
    if time is None and "/" in _text(fields.get("requesttime")):    # a time in API Gateway, a duration in nginx
        time = fields["requesttime"]
    return {
        "ip": ip, "time": parse_time(time), "method": request[0], "path": request[1],
        "status": status, "size": _number(first(_SIZE)) or 0, "referer": referer,
        "ua": agent, "forwarded": _text(first(_FORWARDED)),
    }


# --------------------------------------------------------------------------- #
# IIS and CloudFront (W3C extended log format)
# --------------------------------------------------------------------------- #

_DIRECTIVE = re.compile(r"#(Software|Version|Date|Start-Date|End-Date|Remark|Fields):", re.IGNORECASE)
_DAY = re.compile(r"\d{4}-\d\d-\d\d[ \t]")

# The columns IIS writes unless told otherwise, with and without the referrer (before IIS 8).
# For lines that come without their heading, as from a pipe that was opened too late.
_IIS = "date time sip csmethod csuristem csuriquery sport csusername cip csuseragent csreferer scstatus scsubstatus scwin32status timetaken"
_IIS_COLUMNS = {len(names): names for names in (tuple(_IIS.split()), tuple(_IIS.replace(" csreferer", "").split()))}

# Other columns, told by what is in them: site, computer and server address before the method, protocol, cookie, referrer
# and host around the user agent. IIS writes a space inside a value as "+", so a visitor cannot add columns.
_IIS_LINE = re.compile(
    r"\S+ \S+ (?:W3SVC\d+ )?(?:(?![\d.]+ )[\w-][\w.-]* (?=[\da-fA-F.:%]+ [A-Z]))?(?:(?:\d{1,3}(?:\.\d{1,3}){3}|[\da-fA-F:.]*:[\da-fA-F:.%]*) )?"
    r"(?P<csmethod>[A-Za-z_-]{3,20}) (?P<csuristem>[/*]\S*) (?P<csuriquery>\S+) (?P<sport>\d{1,5}) (?P<csusername>\S+) (?P<cip>[\da-fA-F.:]+)(?:%\w+)? "
    r"(?:HTTP/[\d.]+ )?(?P<csuseragent>\S+) (?P<more>(?:\S+ ){0,3}?)(?P<scstatus>\d{3}) (?P<scsubstatus>\d{1,3}) (?P<scwin32status>\d{1,10})"
    r"(?: \d+){0,4}(?: (?P<xforwardedfor>(?=[\da-fA-F,+]*[.:])[\da-fA-F.:,+]+|-)(?: \d+)?)?$")


def _guess_iis(text: str) -> Optional[Dict[str, str]]:
    m = _IIS_LINE.match(text)
    if not m or not is_address(m["cip"]):
        return None
    row = {k: v or "-" for k, v in m.groupdict().items()}
    row["date"], row["time"] = text.split(" ", 2)[:2]
    row["csreferer"] = next((v for v in row.pop("more").split() if v.startswith(("http://", "https://"))), "-")
    return row


# CloudFront has a heading in every file, which "cat" or a collector may have dropped. Columns are only added at the end.
_CLOUDFRONT = tuple((
    "date time xedgelocation scbytes cip csmethod cshost csuristem scstatus csreferer csuseragent csuriquery cscookie "
    "xedgeresulttype xedgerequestid xhostheader csprotocol csbytes timetaken xforwardedfor").split())
_CLOUDFRONT_LINE = re.compile(r"\d{4}-\d\d-\d\d\t\d\d:\d\d:\d\d\t[A-Z]{3}\d")

# Windows sign-in takes several requests, and IIS logs the first ones as refused although nobody
# gave a wrong password: 401.2 asks for credentials, this Win32 code asks for the next step.
_NO_CREDENTIALS = "2148074254"


def is_heading(line: str) -> bool:
    """Whether a line describes the log instead of a request, or holds nothing. IIS fills
    the unused end of a file that it is still writing with NUL bytes."""
    text = line.strip().strip("\0")
    return not text or _DIRECTIVE.match(text) is not None


class W3CReader:
    """What the earlier lines of a log say about the next one. IIS and CloudFront name their
    columns in a ``#Fields:`` line."""

    def __init__(self) -> None:
        self._columns: Tuple[str, ...] = ()
        self.host_first = False     # the lines start with a host or a header, and the client comes second

    def reads(self, text: str) -> bool:
        """Whether a line may be in this format. If so, no other is tried first: IIS writes
        requests unescaped, and one could be made to look like a line in another format."""
        return _DAY.match(text) is not None or bool(self._columns) and "date" not in self._columns

    def heading(self, text: str) -> None:
        if text[:8].lower() == "#fields:":
            self._columns = tuple(re.sub(r"[\W_]", "", name).lower() for name in text[8:].split())

    def parse(self, text: str) -> Optional[Dict[str, Any]]:
        """The parts of one line, or None if it does not fit the columns."""
        # Not split(): a decoded address may hold other kinds of space, which would shift the columns.
        values = text.split("\t" if "\t" in text else " ")
        columns = self._columns or _IIS_COLUMNS.get(len(values), ())
        if len(columns) != len(values) and len(values) >= len(_CLOUDFRONT) and _CLOUDFRONT_LINE.match(text):
            columns, values = _CLOUDFRONT, values[:len(_CLOUDFRONT)]
        if len(columns) != len(values):
            row = None if self._columns else _guess_iis(text)
            return _w3c_parts(row) if row else None
        parts = _w3c_parts(dict(zip(columns, values)))
        if parts and not self._columns and not is_address(parts["ip"]):     # a guess at the columns
            return None
        return parts


def _w3c_parts(row: Dict[str, str]) -> Optional[Dict[str, Any]]:
    ip, target, status = bare_address(row.get("cip", "")).partition("%")[0], _w3c_target(row), row.get("scstatus", "")
    if ip in ("", "-") or target is None or not re.match(r"\d{3}$", status, re.ASCII):
        return None
    return {
        "ip": ip, "time": parse_time(f"{row.get('date')} {row.get('time')}"),
        # "-" as the method: the log does not record it, which says nothing about the request.
        "method": _w3c_text(row, "csmethod") if "csmethod" in row else "-", "path": target,
        "status": int(status), "size": _number(row.get("scbytes")) or 0, "referer": _w3c_text(row, "csreferer"),
        "ua": (_w3c_text(row, "csuseragent") or "-") if "csuseragent" in row else None,
        "forwarded": _w3c_text(row, "csxforwardedfor") or _w3c_text(row, "xforwardedfor"),
        "challenge": _is_challenge(row),
    }


def _w3c_text(row: Dict[str, str], name: str) -> str:
    value = row.get(name, "-")
    if value == "-":
        return ""
    # IIS writes a space as "+", CloudFront as "%20".
    return unquote(value) if _is_cloudfront(row) else value.replace("+", " ")


def _is_cloudfront(row: Dict[str, str]) -> bool:
    return "xedgelocation" in row or "xedgeresulttype" in row or "xedgerequestid" in row


def _is_challenge(row: Dict[str, str]) -> bool:
    return row["scstatus"] == "401" and (row.get("scsubstatus") == "2" or row.get("scwin32status") == _NO_CREDENTIALS)


def _w3c_target(row: Dict[str, str]) -> Optional[str]:
    stem, query = row.get("csuristem"), row.get("csuriquery", "-")
    if stem is None:
        return row.get("csuri")
    if _is_cloudfront(row):                     # logged encoded, and "%" as "%25"
        return (stem if query in ("", "-") else f"{stem}?{query}").replace("%25", "%")
    stem = stem.replace("+", " ").replace("?", "%3F")                       # logged decoded
    return stem if query in ("", "-") else f"{stem}?{query}"


# --------------------------------------------------------------------------- #
# AWS load balancers
# --------------------------------------------------------------------------- #

# Application Load Balancer, or Classic if the line does not start with a type:
# type time name client:port target:port three-durations status target-status received sent "request" "agent" ...
_BALANCER = re.compile(
    r"(?:[a-z0-9]{1,20} )?(?P<time>\d{4}-\d\d-\d\dT[\d:.]+Z) \S+ (?P<client>\S+) \S+ (?:-|-?[\d.]+) (?:-|-?[\d.]+) (?:-|-?[\d.]+) "
    r"(?P<status>\d{3}) \S+ \S+ (?P<size>\d+) (?=\")")
_QUOTED = re.compile(r'"(?P<request>(?:[^"\\]|\\.)*)"(?: "(?P<ua>(?:[^"\\]|\\.)*)"(?= |$)|$)')
# A stray quote or backslash from the client must not make the line unreadable.
_QUOTED_LOOSELY = re.compile(r'"(?P<request>.*?)" "(?P<ua>.*?)"(?: |$)')


def parse_balancer(text: str) -> Optional[Dict[str, Any]]:
    """The parts of one line of an AWS load balancer; request and agent as logged."""
    head = _BALANCER.match(text)
    m = head and (_QUOTED.match(text, head.end()) or _QUOTED_LOOSELY.match(text, head.end()))
    if not head or not m:
        return None
    client = head["client"]
    ip = bare_address(client) if client.startswith("[") else client.rpartition(":")[0]
    if _address(ip) is None:
        return None
    return {"ip": ip, "time": parse_time(head["time"]), "status": int(head["status"]), "size": int(head["size"]),
            "request": m["request"], "ua": m["ua"]}


def split_balancer_request(request: str) -> Tuple[str, str]:
    """(method, target). The balancer logs whole addresses, and "-" for a method it could not read."""
    if request.startswith("- "):
        return "", "-"
    method, target = split_request(request)
    target = re.sub(r"^[A-Za-z]+://[^/?#]*", "", target) if method else target
    return method, target or "/"
