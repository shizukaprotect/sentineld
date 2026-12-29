"""
Text access logs that are neither Common/Combined nor W3C: HAProxy, Envoy and Istio, Squid,
Uvicorn, Caddy's console output, Apache's ssl_request_log, and what a log collector puts in front of a line.

Some of these programs write a visitor's quotes as they came, so a visitor can make a line look
as if it had other fields. Fields are therefore read from the side that the server wrote. Where
that is not possible, the text is still searched for attacks, but no status or address is taken
from it: the status is then 0 and the address "-".
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, Optional, Tuple

from .log_formats import bare_address, is_address, parse_json, parse_time, split_balancer_request, split_request

Parts = Dict[str, Any]


def parse_text(text: str) -> Optional[Parts]:
    """The parts of a line in one of the formats of this module, or None."""
    return (_parse_haproxy(text) or _parse_envoy(text) or _parse_squid(text) or _parse_uvicorn(text)
            or _parse_caddy(text) or _parse_ssl_request(text))


def _parts(ip: str, time: Any, request: Tuple[str, str], status: int, size: int = 0, **more: Any) -> Parts:
    return {"ip": ip, "time": time, "method": request[0], "path": request[1], "status": status, "size": size, **more}


# --------------------------------------------------------------------------- #
# HAProxy (option httplog, option httpslog)
# --------------------------------------------------------------------------- #

# client:port [time] frontend backend/server five-timers status size ... "request"
_HAPROXY = re.compile(
    r"(?P<client>\S{1,100}):\d{1,5} \[(?P<time>\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d\.\d{3})\] \S+ \S+ "
    r"-?\d+/-?\d+/-?\d+/-?\d+/\+?-?\d+ (?P<status>-?\d{1,3}) \+?(?P<size>\d+) ")
# The request is the only field with quotes, except for a captured cookie, and then the last one.
# "option httpslog" adds two words. HAProxy cuts a long line, and then the closing quote is missing.
_HAPROXY_REQUEST = re.compile(r'(?:^| )"(?P<request>[^"]*)"(?: [^" ]+ [^" ]+)?$')
_HAPROXY_ESCAPE = re.compile(r"#([0-9A-F]{2})")
_CAPTURED = re.compile(r"\{([^{}]*)\}")
_AGENT_LIKE = re.compile(r"[A-Za-z][\w.+-]{0,60}/\d")
_LINK_LIKE = re.compile(r"https?://", re.IGNORECASE)
# The name of a site, an address, languages, or a list of media types.
_PLAIN_CAPTURE = re.compile(r"(?:[\w.:;=*+-]|, ?)*$|[\w.*+-]+/[\w.*+-]+(?:;\s?[\w=.]+)*(?:, ?[\w.*+-]+/[\w.*+-]+(?:;\s?[\w=.]+)*)*$")


def unescape_haproxy(value: str) -> str:
    """HAProxy writes quotes, "#" and control bytes as "#" and two digits."""
    return _HAPROXY_ESCAPE.sub(lambda m: chr(int(m[1], 16)), value)


def _captured_headers(blocks: Iterable[str]) -> Tuple[str, Optional[str]]:
    """(referrer, user agent). Which headers are captured is up to the administrator, and the log does not name them."""
    referer, agent = "", None
    others = []
    for value in (unescape_haproxy(v) for block in blocks for v in block.split("|")):
        if agent is None and _AGENT_LIKE.match(value):
            agent = value
        elif not referer and _LINK_LIKE.match(value):
            referer = value
        elif not _PLAIN_CAPTURE.match(value):
            others.append(value)
    # Neither the name of a site nor what a browser sends: whatever header it was, it has to be looked at.
    if others and agent is None:
        agent = others.pop(0)
    return referer or (others[0] if others else ""), agent


def _parse_haproxy(text: str) -> Optional[Parts]:
    head = _HAPROXY.match(text)
    if not head or not (is_address(head["client"]) or head["client"] == "unix"):
        return None
    rest = text[head.end():]
    start = rest.find('"')
    if start < 0:
        return None
    if rest[start - 1:start] == "\\":           # some syslog daemons escape the quotes once more
        rest = rest.replace('\\"', '"')
        start -= 1
    m = _HAPROXY_REQUEST.search(rest)
    request = m["request"] if m else rest[start + 1:]
    referer, agent = _captured_headers(_CAPTURED.findall(rest, 0, m.start("request") if m else start))
    # What HAProxy could not read as HTTP is not in the log, so there is nothing to look at.
    target = ("", "-") if request == "<BADREQ>" else split_balancer_request(unescape_haproxy(request))
    return _parts(bare_address(head["client"]), parse_time(head["time"]), target,
                  max(0, int(head["status"])), int(head["size"]), referer=referer, ua=agent)


# --------------------------------------------------------------------------- #
# Envoy and Istio
# --------------------------------------------------------------------------- #

_ENVOY = re.compile(r'\[(?P<time>\d{4}-\d\d-\d\dT[\d:.]{8,20}Z)\] "')
_ENVOY_REQUEST = re.compile(r'(?P<request>[^ ]* [^ ]* [^ ]*)" (?P<status>\d{1,3}) ')
# Flags, and with Istio also reasons, up to: received sent duration upstream-duration
_ENVOY_COUNTS = re.compile(r'(?:[^\s"]+ |"[^"]*" ){1,30}?\d+ (?P<size>\d+) (?:\d+|-) (?:\d+|-) (?=")')


def _parse_envoy(text: str) -> Optional[Parts]:
    """[time] "request" status ... "x-forwarded-for" "agent" "id" "host" "upstream", and with Istio
    also: cluster local local CLIENT server-name route. Envoy itself does not log the client."""
    head = _ENVOY.match(text)
    if not head:
        return None
    time, m = parse_time(head["time"]), _ENVOY_REQUEST.match(text, head.end())
    if not m:                                   # spaces in the path: where it ends is anyone's guess
        return _parts("-", time, split_balancer_request(text[head.end():]), 0, ua=None)
    last = text.rfind('"')
    words = text[last + 1:].split(" ")
    ip = bare_address(words[4]) if len(words) == 7 else ""
    counts = _ENVOY_COUNTS.match(text, m.end())
    quoted = text[counts.end() + 1:last] if counts else text[m.end():last]
    # Both headers are the visitor's, and are logged as they came: with quotes in them, they
    # cannot be told apart.
    values = quoted.split('" "')
    clear = counts is not None and len(values) == 5 and quoted.count('"') == 8
    agent = values[1] if clear else quoted
    return _parts(ip if is_address(ip) else "-", time, split_balancer_request(m["request"]), int(m["status"]),
                  int(counts["size"]) if counts else 0, ua=agent, forwarded=values[0] if clear else "")


# --------------------------------------------------------------------------- #
# Squid
# --------------------------------------------------------------------------- #

# time duration client result/status size method URL user hierarchy/peer type
_SQUID = re.compile(r"(?P<time>\d{9,11}\.\d{3}) +-?\d+ (?P<ip>\S+) [A-Z_]+/(?P<status>\d{3}) (?P<size>\d+) (?P<method>\S+) (?=\S)")


def _parse_squid(text: str) -> Optional[Parts]:
    m = _SQUID.match(text)
    if not m or not is_address(m["ip"]):
        return None
    url = text[m.end():]
    tail = url.rsplit(" ", 3)
    if len(tail) == 4 and "/" in tail[2]:
        url = tail[0]
    request = split_balancer_request(f"{m['method']} {url}")
    if url.startswith("error:"):                # no request arrived, or none that Squid could read
        request = ("", "-")
    return _parts(m["ip"], parse_time(m["time"]), request, int(m["status"]), int(m["size"]), ua=None)


# --------------------------------------------------------------------------- #
# Uvicorn
# --------------------------------------------------------------------------- #

# The status is at the end, and the end is the server's: a query may hold quotes.
_UVICORN = re.compile(r'(?:INFO: +)?(?P<client>\S{1,100}):\d{1,5} - "(?P<request>.*)" (?P<status>\d{3})(?: [A-Za-z][A-Za-z \'-]*)?$')
_COLOUR = re.compile(r"\x1b\[[\d;]{0,10}m")


def _parse_uvicorn(text: str) -> Optional[Parts]:
    if text[:9].find("\x1b[") >= 0:
        text = _COLOUR.sub("", text)
    m = _UVICORN.match(text)
    if not m or not is_address(m["client"]):
        return None
    return _parts(bare_address(m["client"]), None, split_balancer_request(m["request"]), int(m["status"]), ua=None)


# --------------------------------------------------------------------------- #
# The second log that Apache's HTTPS example writes (ssl_request_log)
# --------------------------------------------------------------------------- #

# [time] client protocol cipher "request" size. It has no status.
_SSL_REQUEST = re.compile(r'\[(?P<time>[^\[\]]{1,60})\] (?P<ip>\S+) (?:(?:TLS|SSL)v[\d.]+|-) \S+ "(?P<request>(?:[^"\\]|\\.)*)" (?P<size>\d+|-)$')
_APACHE_ESCAPE = re.compile(r'\\(?:x([0-9a-f]{2})|(["\\]))')


def _parse_ssl_request(text: str) -> Optional[Parts]:
    m = _SSL_REQUEST.match(text)
    if not m or not is_address(m["ip"]):
        return None
    request = _APACHE_ESCAPE.sub(lambda e: chr(int(e[1], 16)) if e[1] else e[2], m["request"])
    return _parts(m["ip"], parse_time(m["time"]), split_request(request), 0, int(m["size"]) if m["size"] != "-" else 0, ua=None)


# --------------------------------------------------------------------------- #
# Caddy, written for a terminal
# --------------------------------------------------------------------------- #

# time level logger message {fields}, with tabs in between
_CADDY = re.compile(r"(?P<time>\d{4}[/-]\d\d[/-]\d\d[T ][^\t]{8,24})\t[^\t{]{1,40}\t(?:[^\t{]{1,200}\t){1,3}(?=\{)")


def _parse_caddy(text: str) -> Optional[Parts]:
    m = _CADDY.match(text)
    parts = parse_json(text[m.end():]) if m else None
    if m and parts and parts["time"] is None:
        parts["time"] = parse_time(m["time"].replace("/", "-"))
    return parts


# --------------------------------------------------------------------------- #
# What stands in front of a line
# --------------------------------------------------------------------------- #

_ISO = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)"
_PREFIX = re.compile("|".join((
    # syslog as in RFC 5424
    r"(?:<\d{1,3}>)?1 (?P<a>ISO|-) \S{1,255} \S{1,48} \S{1,128} \S{1,32} (?:-|(?:\[[^\]]*\]){1,9}) (?:\ufeff)?",
    # syslog and journald: time, host and program[number]:
    r'(?:<\d{1,3}>)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|(?P<b>ISO)) (?:[^\s{"]{0,254}[^\s{":] )?'
    r'[^\s:\[{"]{1,100}(?:\[[\w.-]{1,40}\])?: ',
    r"(?:<\d{1,3}>)?[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d ",
    # "docker logs --timestamps", and the files that Kubernetes keeps of a container's output
    r"(?P<c>ISO) (?:std(?:out|err) [FP] )?",
    # "docker compose logs", and "kubectl logs --prefix"
    r"[\w.-]{1,100} +\| ", r"ACCESS (?=\[)", r"\[pod/[^\]\s]{1,400}\] ")).replace("ISO", _ISO))


def unwrap(text: str) -> Optional[Tuple[str, Any]]:
    """(the line without what a log collector added, the time that this named), or None."""
    if text.startswith("{"):
        return _unwrap_json(text)
    m = _PREFIX.match(text)
    if not m:
        return None
    return text[m.end():].strip(), parse_time(m["a"] or m["b"] or m["c"] or "")


def _unwrap_json(text: str) -> Optional[Tuple[str, Any]]:
    """Docker's own files, and "journalctl -o json"."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    line, time = (data.get("log", data.get("message")), data.get("time")) if "stream" in data else (
        data.get("MESSAGE"), data.get("__REALTIME_TIMESTAMP"))
    return (line.strip(), parse_time(time)) if isinstance(line, str) else None
