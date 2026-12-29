"""Lines as real servers and collectors write them, where a written format description says less. All values are made up."""
import json
import time

import pytest

from sentineld.log_analyzer import LogAnalyzer, parse_line
from sentineld.log_formats import W3CReader, parse_networks

DAY = "2026-12-24 10:00:00"
UA = "Mozilla/5.0+(Windows+NT+10.0)"


def seen(line, reader=None):
    ev = parse_line(line, (), reader)
    return ev and (ev.ip, ev.method, ev.path, ev.status)


@pytest.mark.parametrize("line", [
    f"{DAY} W3SVC1 GET /a x=1 80 - 203.0.113.5 {UA} - - shop.example 404 0 2 100 200 3",
    f"{DAY} W3SVC2 WEB01 10.0.0.4 GET /a x=1 80 - 203.0.113.5 HTTP/1.1 {UA} - - shop.example 404 0 2 100 200 3",
    f"{DAY} 10.0.0.4 GET /a x=1 443 - 203.0.113.5 - - shop.example 404 0 2 12",
    f"{DAY} 10.0.0.4 GET /a x=1 443 SHOP\\ayse 203.0.113.5 {UA} sid=1;+b=2 https://shop.example/ 404 0 2 12",
    f"{DAY} mail01 10.0.0.4 GET /a x=1 443 - 203.0.113.5 {UA} - 404 0 2 12 198.51.100.7,10.0.0.9 59050",
])
def test_iis_columns_without_a_heading(line):
    assert seen(line) == ("203.0.113.5", "GET", "/a?x=1", 404)
    assert parse_line(line).time.isoformat() == "2026-12-24T10:00:00+00:00"


def test_iis_without_a_heading_more():
    ev = parse_line(f"{DAY} fe80::1%3 POST /b - 444 - fe80::2%3 {UA} - 200 0 0 4")
    assert (ev.ip, ev.path, ev.ua) == ("fe80::2", "/b", UA.replace("+", " "))
    behind = f"{DAY} 10.0.0.4 GET /a - 443 - 10.0.0.9 {UA} https://shop.example/?q=1 200 0 0 12 198.51.100.7"
    ev = parse_line(behind, parse_networks(["10.0.0.0/8"]))
    assert (ev.ip, ev.referer) == ("198.51.100.7", "https://shop.example/?q=1")
    # A heading has the last word, and other text is no request.
    reader = W3CReader()
    reader.heading("#Fields: date time c-ip cs-uri-stem sc-status")
    assert seen(behind, reader) is None
    assert seen(f"{DAY} INFO GET /a done") is None


def test_cloudfront_with_fewer_columns_than_its_heading():
    reader = W3CReader()
    reader.heading("#Fields: " + " ".join(["date", "time", "x-edge-location", *(f"c{i}" for i in range(30))]))
    line = "\t".join(["2026-12-24", "10:00:00", "IST50-C1", "9", "203.0.113.5", "GET", "d.cloudfront.example", "/a", "404", "-", "UA", "x=1",
                      "-", "Error", "id", "shop.example", "https", "9", "0.1", "-", "TLSv1.3"])
    assert seen(line, reader) == ("203.0.113.5", "GET", "/a?x=1", 404)


@pytest.mark.parametrize("line, want", [
    ('2001:db8:: - ayse [24/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "UA"', ("2001:db8::", "GET", "/a", 200)),
    ('203.0.113.5 - - [24/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" - - "-" "-" 7 "-" "-" 0ms', ("203.0.113.5", "GET", "/a", 0)),
    ('shop.example 198.51.100.7, 10.0.0.1, 203.0.113.5 - - [24/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "UA"',
     ("203.0.113.5", "GET", "/a", 200)),
    ('shop.example:80 "198.51.100.7, 10.0.0.1" 203.0.113.5 - - [24/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "UA"',
     ("203.0.113.5", "GET", "/a", 200)),
    ('[24/Dec/2026:10:00:00 +0000] 203.0.113.5 TLSv1.3 TLS_AES_256_GCM_SHA384 "GET /a?q=\\"x HTTP/1.1" 5', ("203.0.113.5", "GET", '/a?q="x', 0)),
    ('ACCESS [2026-12-24T10:00:00.123Z] "GET /a HTTP/1.1" 200 - 0 9 1 1 "203.0.113.5" "UA" "id" "shop.example" "10.0.0.2:80"',
     ("-", "GET", "/a", 200)),
    ('shop.example 198.51.100.7, 203.0.113.5 - - [24/Dec/2026:10:00:00 +0000] "GET /a" b HTTP/1.1" 200 5 "-" "UA"',
     ("203.0.113.5", "GET", '/a" b HTTP/1.1" 200 5 "-" "UA"', 0)),
    (json.dumps({"message": '203.0.113.5 - - [24/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 5', "stream": "stdout"}),
     ("203.0.113.5", "GET", "/a", 200)),
    (json.dumps({"time": "24/Dec/2026:10:00:00 +0000", "remote_ip": "203.0.113.5", "request": "GET /a HTTP/1.1", "response": 304, "bytes": 0}),
     ("203.0.113.5", "GET", "/a", 304)),
    (json.dumps({"ip": "203.0.113.5", "requestTime": "24/Dec/2026:10:00:00 +0000", "routeKey": "GET /a", "status": "200"}),
     ("203.0.113.5", "GET", "/a", 200)),
])
def test_lines_that_were_not_read_before(line, want):
    assert seen(line) == want


def haproxy(captured):
    return (f"203.0.113.5:4000 [24/Dec/2026:10:00:00.123] fe be/s1 0/0/0/1/1 200 99 - - ---- 1/1/0/0/0 0/0 {{{captured}}} "
            '"GET / HTTP/1.1"')


def test_haproxy_headers_are_searched_whatever_they_look_like():
    for value in ("#22><script>alert(1)</script>", "x' or 1=1-- ", "a|() #7B :; #7D; /bin/cat /etc/passwd", "() #7B :;#7D; cat /etc/passwd"):
        assert any(f.severity >= 30 for f in LogAnalyzer().feed_lines([haproxy(value)])), value
    ev = parse_line(haproxy("shop.example:443|tr-TR,tr;q=0.9|gzip, deflate|text/html, application/xml;q=0.9"))
    assert ev.ua is None and not ev.referer


@pytest.mark.parametrize("line", [
    f"{DAY} " + "a.b-" * 20000, f"{DAY} GET / - 80 - ::1 " + "x " * 20000, f"{DAY} 1.1.1.1 GET / - 80 - ::1 u " + "200 0 0 " * 9000 + "x",
    f"{DAY} GET / - 80 - ::1 u 200 0 0 " + "1,.:" * 20000 + "x", "a.b " + "1.1, " * 20000, 'a.b "' + "1.1, " * 20000,
    haproxy("a/b, " * 15000 + "|" + "a/b;a=1;" * 9000 + "!"), "[" + "1" * 60 + "] ::1 - x \"" + "\\\\" * 30000], ids=str.__len__)
def test_long_lines_stay_fast(line):
    begin = time.perf_counter()
    parse_line(line)
    assert time.perf_counter() - begin < 1
