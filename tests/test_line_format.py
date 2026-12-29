"""--log-format: logs described with an Nginx log_format or an Apache LogFormat."""
import json
import random
import time
from datetime import datetime, timezone

import pytest

from sentineld.blocklist import Blocklist
from sentineld.cli import main
from sentineld.line_format import LineFormat
from sentineld.live import LiveAnalyzer
from sentineld.log_analyzer import LogAnalyzer, parse_line
from sentineld.log_formats import parse_networks
from sentineld.panel import Traffic

STAMP = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc).timestamp()
CLOCK = "[24/Dec/2026:10:00:00 +0000]"
XSS = "/?q=<script>alert(1)</script>"
SHOP = '$remote_addr - $remote_user [$time_local] $host "$request" $status $body_bytes_sent $request_time "$http_user_agent"'


def shop(request="GET /a?b=1 HTTP/1.1", user="-", host="example.com", ua="UA", status="404"):
    return f'203.0.113.5 - {user} {CLOCK} {host} "{request}" {status} 12 0.004 "{ua}"'


def seen(log_format, line):
    ev = parse_line(line + "\n", w3c=LineFormat(log_format))
    return ev and (ev.ip, ev.method, ev.path, ev.status)


def names(findings):
    return {f.technique for f in findings}


REQUEST = ("203.0.113.5", "GET", "/a?b=1", 404)


@pytest.mark.parametrize("log_format, line", [
    (SHOP, shop()),
    ("$status|$remote_addr|$request_uri|$request_method|$msec", f"404|203.0.113.5|/a?b=1|GET|{STAMP:.3f}"),
    ("${time_iso8601} ${remote_addr} $request $status", "2026-12-24T10:00:00+00:00 203.0.113.5 GET /a?b=1 HTTP/1.1 404"),
    ("$remote_addr $request_method $scheme://$host$request_uri $status [$time_local]",
     f"203.0.113.5 GET https://example.com/a?b=1 404 {CLOCK}"),
    ("$remote_addr $request_method $uri$is_args$args $status $time_iso8601", "203.0.113.5 GET /a?b=1 404 2026-12-24T10:00:00Z"),
    ("$remote_addr $request_method $uri $args $status $time_local", "203.0.113.5 GET /a b=1 404 24/Dec/2026:10:00:00 +0000"),
    ("$time_local $my_own $remote_addr $request_method $request_uri $status", "24/Dec/2026:10:00:00 +0000 x 203.0.113.5 GET /a?b=1 404"),
    ('%v %h %l %u %t "%r" %>s %b %D', f'example.com 203.0.113.5 - - {CLOCK} "GET /a?b=1 HTTP/1.1" 404 - 57'),
    ('%{%Y-%m-%d %T %z}t %a %m %U%q %H %s', "2026-12-24 10:00:00 +0000 203.0.113.5 GET /a?b=1 HTTP/1.1 404"),
    (r'%{sec}t,%{c}a,%a,\"%r\",%>s,100%%', f'{STAMP:.0f},10.0.0.1,203.0.113.5,"GET /a?b=1 HTTP/1.1",404,100%'),
    (r'%h\t%{begin:msec}t\t%!200,304{Cookie}i\t%r\t%>s', f"203.0.113.5\t{STAMP * 1000:.0f}\tx=1\tGET /a?b=1 HTTP/1.1\t404"),
])
def test_formats(log_format, line):
    ev = parse_line(line, w3c=LineFormat(log_format))
    assert (ev.ip, ev.method, ev.path, ev.status) == REQUEST and int(ev.time.timestamp()) == STAMP


def test_all_fields_arrive():
    log_format = r'%h %{X-Forwarded-For}i %t \"%r\" %>s %B \"%{Referer}i\" \"%{User-agent}i\"'
    line = f'10.0.0.1 198.51.100.1, 203.0.113.5 {CLOCK} "GET /a?b=1 HTTP/1.1" 404 12 "https://example.com/" "a \\"b\\" \\x41"'
    ev = parse_line(line, w3c=LineFormat(log_format))
    assert (ev.ip, ev.size, ev.referer, ev.ua) == ("10.0.0.1", 12, "https://example.com/", 'a "b" A')
    assert parse_line(line, parse_networks(["10.0.0.0/8"]), LineFormat(log_format)).ip == "203.0.113.5"
    assert parse_line(shop(), w3c=LineFormat(SHOP)).ua == "UA"
    assert parse_line("203.0.113.5 / 200", w3c=LineFormat("%h %U %s")).ua is None        # not logged, so not missing
    assert parse_line("203.0.113.5 / 200", w3c=LineFormat("%h %U %s")).method == "-"


@pytest.mark.parametrize("log_format, message", [
    ("", "client's address"), ("combined", "client's address"), ('$time_local "$request" $status', "client's address"),
    ("%h %r", "status"), ("%h %>s", "request"), ("$remote_addr$status $request", "nothing in between"),
    ("%h %>s %r %Z", "does not know"), ("%h %>s%r", "nothing in between")])
def test_formats_that_cannot_work(log_format, message):
    with pytest.raises(ValueError, match=message):
        LogAnalyzer(log_format=log_format)


# -- a visitor cannot write the log ----------------------------------------------------------- #

@pytest.mark.parametrize("line", [
    shop(user=f'x {CLOCK} example.com'), shop(user="198.51.100.1 - y ["), shop(user="a] b"),
    shop(request='GET /?a=\\" 200 5 0.1 \\"x HTTP/1.1'), shop(ua='x\\" 200 5 0.1 \\"y'), shop(ua="x\\\\"),
    shop(request='GET /?a=" HTTP/1.1'), shop(ua='" 200 5 0.1 "'), shop(ua="x\\")])      # the last three as a server that escapes nothing
def test_client_and_status_are_the_servers(line):
    ev = parse_line(line, w3c=LineFormat(SHOP))
    assert ev.ip == "203.0.113.5" and ev.status in (404, 0)


def test_what_is_uncertain_is_not_believed():
    log_format = "$remote_addr $http_cookie $status $http_user_agent"
    with pytest.raises(ValueError):
        LineFormat(log_format)
    log_format += " $request_uri"
    ev = parse_line("203.0.113.5 a 200 b 404 UA /?q=<script>", w3c=LineFormat(log_format))
    assert (ev.ip, ev.status) == ("203.0.113.5", 0) and "/?q=<script>" in ev.path


def test_the_true_values_or_none():
    """Whatever a visitor sends, a status or address is the server's, or not taken at all."""
    rng = random.Random(7)
    parts = [" ", '\\"', '"', "[", "]", "|", "-", " 200 ", "198.51.100.1", " - ", "GET", "/", "HTTP/1.1", CLOCK, "\\\\", "x"]
    formats = [SHOP, "$remote_addr|$request_uri|$status|$http_user_agent|$time_iso8601",
               "$host $remote_addr $request_method $request_uri $status $http_user_agent",
               '$http_x_forwarded_for $remote_addr [$time_local] "$request" $status', "$request_uri $remote_addr $status $http_user_agent"]
    certain = 0
    for i in range(20_000):
        log_format, line = formats[i % len(formats)], ""
        line = log_format
        for name, value in (("$remote_addr", "203.0.113.5"), ("$time_local", CLOCK[1:-1]), ("$time_iso8601", "2026-12-24T10:00:00Z"),
                            ("$body_bytes_sent", "1"), ("$request_time", "0.1"), ("$request_method", "GET"), ("$status", "404"), ("$host", "example.com")):
            line = line.replace(name, value)
        for name in ("$http_x_forwarded_for", "$request_uri", "$request", "$remote_user", "$http_user_agent"):
            line = line.replace(name, "".join(rng.choice(parts) for _ in range(rng.randrange(1, 7))))
        ev = parse_line(line.strip(), w3c=LineFormat(log_format))
        if ev is not None:
            assert ev.ip in ("203.0.113.5", "-") and ev.status in (404, 0), (log_format, line)
            certain += ev.status == 404 and ev.ip != "-"
    assert certain > 10_000


@pytest.mark.parametrize("line", [
    shop(f"GET {XSS} HTTP/1.1"), shop(f'GET /?a="{XSS} HTTP/1.1'), shop(ua='"<script>alert(1)</script>'),
    shop(ua="<script>alert(1)</script>\\"), shop(f"GET {XSS} HTTP/1.1", user="a [b] c")])
def test_attacks_are_found(line):
    assert "script_tag" in names(LogAnalyzer(log_format=SHOP).feed_lines([line]))


@pytest.mark.parametrize("line", [
    "started", shop(status="40x"), shop()[:-1], f'203.0.113.5 - - {CLOCK} "GET / HTTP/1.1" 200 1', '{"ip": "203.0.113.5"}'])
def test_other_lines_are_counted_as_unread(line):
    a = LogAnalyzer(log_format=SHOP)
    assert a.feed_lines([line, "", "\n"]) == [] and a.unparsed_lines == 1


@pytest.mark.parametrize("filler", ["a", " ", '"', '" ', "\\", '\\"', "- ", " [", "] ", "|", '" 200 '])
@pytest.mark.parametrize("log_format", [SHOP, "$remote_addr|$request_uri|$status|$http_user_agent", "%h %l %u %t %r %>s %{Cookie}i %{Referer}i"])
def test_long_lines_stay_fast(log_format, filler):
    text, reader = filler * (200_000 // len(filler)), LineFormat(log_format)
    started = time.process_time()
    for line in (text, shop(f"GET /{text} HTTP/1.1"), shop(user=text), shop(ua=text), f"203.0.113.5|{text}|200|{text}",
                 f"203.0.113.5 - - {CLOCK} {text} 200 {text}"):
        parse_line(line, w3c=reader)
    assert time.process_time() - started < 2


# -- where it can be used ----------------------------------------------------------------------- #

def test_command_line_block_and_panel(tmp_path, capsys):
    log = tmp_path / "log"
    log.write_text((shop(f"GET {XSS} HTTP/1.1").replace("203.0.113.5", "8.8.8.8") + "\n") * 5)
    assert main(["logs", str(log)]) == 2                                                # not recognised by itself
    capsys.readouterr()
    assert main(["logs", str(log), str(log), "--json", "--log-format", SHOP]) == 1
    out = capsys.readouterr()
    assert "ip:8.8.8.8" in out.out and out.err == ""
    main(["block", str(log), "--json", "--log-format", SHOP])
    assert [e["address"] for e in json.loads(capsys.readouterr().out)] in ([], ["8.8.8.8/32"])
    assert main(["logs", str(log), "--log-format", "$request $status"]) == 2
    assert "client's address" in capsys.readouterr().err
    traffic = Traffic(str(log), log_format=SHOP)
    state = traffic.since(0)
    traffic.close()
    assert (state["parsed"], state["unparsed"]) == (5, 0) and state["alerts"][0]["ip"] == "8.8.8.8"
    assert LiveAnalyzer(log_format=SHOP).feed(shop(f"GET {XSS} HTTP/1.1"))[0]["ip"] == "203.0.113.5"
    assert Blocklist(log_format=SHOP).analyzer.parse(shop()).status == 404
