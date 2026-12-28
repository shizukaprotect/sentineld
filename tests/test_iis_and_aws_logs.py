"""Access logs of IIS (W3C format) and of AWS load balancers."""
import time
from datetime import datetime, timezone

import pytest

from sentineld.cli import main
from sentineld.live import LiveAnalyzer, follow
from sentineld.log_analyzer import LogAnalyzer, parse_line
from sentineld.log_formats import W3CReader, parse_networks
from sentineld.panel import Traffic

START = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
HEADING = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-12-24 10:00:00\n"
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) "
           "sc-status sc-substatus sc-win32-status time-taken\n")


def names(findings):
    return {f.technique for f in findings}


def iis(stem="/a", query="b=1", method="GET", ip="203.0.113.5", ua="Mozilla/5.0+(X;+Y)", status="404 0 2", clock="10:00:00"):
    return f"2026-12-24 {clock} 10.0.0.9 {method} {stem} {query} 443 - {ip} {ua} https://example.com/r {status} 31\n"


def elb(request="GET https://example.com:443/a?b=1 HTTP/2.0", ua="Mozilla/5.0 (X; Y)", client="203.0.113.5:4711", status="404", kind="h2 "):
    return (f'{kind}2026-12-24T10:00:00.186641Z app/web/0123456789abcdef {client} 10.0.0.1:80 0.000 0.001 0.000 {status} {status} 34 366 '
            f'"{request}" "{ua}" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:x "Root=1-1" "example.com" "-" 0 '
            f'2026-12-24T10:00:00.000000Z "forward" "-" "-" "10.0.0.1:80" "404" "-" "-"\n')


# -- IIS -------------------------------------------------------------------------------- #

def test_iis_default_columns():
    ev = parse_line(iis())
    assert (ev.ip, ev.method, ev.path, ev.status, ev.ua, ev.referer, ev.time) == (
        "203.0.113.5", "GET", "/a?b=1", 404, "Mozilla/5.0 (X; Y)", "https://example.com/r", START)
    older = iis().replace(" https://example.com/r", "")         # IIS 7 has no referrer
    assert parse_line(older).ip == "203.0.113.5" and parse_line(older).referer == ""


def test_iis_columns_follow_the_heading_and_may_change():
    a = LogAnalyzer()
    assert a.parse("#Fields: time c-ip cs-method cs-uri-stem sc-status sc-bytes\n") is None
    ev = a.parse("10:00:00 203.0.113.5 GET /x 200 512\n")
    assert (ev.ip, ev.path, ev.status, ev.size, ev.ua, ev.time) == ("203.0.113.5", "/x", 200, 512, None, None)
    a.parse("#Fields: date time cs-uri-stem c-ip sc-status\n")
    assert a.parse("2026-12-24 10:00:00 /y 198.51.100.7 200\n").ip == "198.51.100.7"


def test_headings_are_not_unread_lines():
    a = LogAnalyzer()
    a.feed_lines((HEADING + iis() + "\0" * 500).splitlines(keepends=True))
    assert (a.parsed_lines, a.unparsed_lines) == (1, 0)
    live = LiveAnalyzer()
    for line in (HEADING + iis()).splitlines():
        live.feed(line)
    assert (live.parsed_lines, live.unparsed_lines) == (1, 0)


@pytest.mark.parametrize("line", [
    iis().replace(" 31\n", "\n"),                              # a column is missing
    iis(ip="-"), iis(ip="somebody"), iis(status="- 0 0"), iis(status="4040 0 0"), "2026-12-24 10:00:00 started\n"])
def test_iis_lines_that_do_not_fit_are_counted_as_unread(line):
    a = LogAnalyzer()
    assert a.feed_lines([line]) == [] and a.unparsed_lines == 1


@pytest.mark.parametrize("stem, query, technique", [
    ("/item", "id=1'+UNION+SELECT+password+FROM+users--", "union_select"),
    ("/item", "id=1%27%20UNION%20SELECT%20password%20FROM%20users--", "union_select"),
    ("/../../windows/win.ini", "-", "dot_dot_slash"),
    ("/x", "q=<script>alert(1)</script>", "script_tag"),
])
def test_attacks_in_iis_logs(stem, query, technique):
    found = LogAnalyzer().feed_lines([iis(stem, query)])
    assert any(technique in name or name in technique for name in names(found)), names(found)


def test_a_question_mark_in_the_name_does_not_start_the_query():
    """IIS logs the path decoded: %3F becomes a question mark."""
    assert parse_line(iis("/a?b/c", "d=1")).path == "/a%3Fb/c?d=1"


def test_an_iis_request_cannot_pose_as_another_line():
    """The path is logged decoded, with whatever kinds of space the client put in."""
    forged = '/x\u00a0-\u00a0-\u00a0[24/Dec/2026:10:00:00\u00a0+0000]\u00a0"GET\u00a0/\u00a0HTTP/1.1"\u00a0200\u00a01'
    assert parse_line(iis(forged)).ip == "203.0.113.5"
    a = LogAnalyzer()
    a.feed_lines([*HEADING.splitlines(), iis(forged).replace(" 31\n", "\n")])
    assert a.unparsed_lines == 1 and not a._state             # unread, not read as somebody else


def test_iis_behind_a_proxy():
    reader, nets = W3CReader(), parse_networks(["10.0.0.0/8"])
    parse_line("#Fields: date time cs-method cs-uri-stem c-ip sc-status X-Forwarded-For", w3c=reader)
    line = "2026-12-24 10:00:00 GET / 10.0.0.1 200 198.51.100.1,+203.0.113.5"
    assert parse_line(line, w3c=reader).ip == "10.0.0.1"
    assert parse_line(line, nets, reader).ip == "203.0.113.5"


@pytest.mark.parametrize("status, guessing", [
    ("401 2 5", False), ("401 1 2148074254", False),            # Windows sign-in, before the password is sent
    ("401 1 1326", True), ("401 1 2148074252", True), ("401 0 0", True)])
def test_windows_sign_in_is_not_password_guessing(status, guessing):
    found = LogAnalyzer().feed_lines(iis("/admin/", "-", status=status, clock=f"10:{i:02}:00") for i in range(40))
    assert ("password_guessing" in names(found)) is guessing


# -- files that IIS is still writing ------------------------------------------------------ #

def collect(log, writes, expected):
    """What follow() yields while *writes* go into the file, each at its own position."""
    got, idle = [], []

    def stop():                                                 # asked whenever there is nothing to read
        if writes:
            at, data = writes.pop(0)
            with open(log, "r+b") as fh:
                fh.seek(at)
                fh.write(data)
            return False
        idle.append(1)
        return len(got) >= expected or len(idle) > 5
    for line in follow(str(log), poll=0.001, stop=stop):
        got.append(line)
    return got


def test_follow_names_the_columns_and_stops_before_the_filling(tmp_path):
    log, old = tmp_path / "u_ex261224.log", (HEADING + iis("/old")).encode()
    log.write_bytes(old + b"\0" * 200_000)
    new = [iis("/one").encode(), iis("/two").encode()]
    got = collect(log, [(len(old), new[0]), (len(old) + len(new[0]), new[1])], 3)
    assert [g.split()[0] for g in got] == ["#Fields:", "2026-12-24", "2026-12-24"]
    assert "/one" in got[1] and "/two" in got[2]


def test_follow_takes_the_latest_heading(tmp_path):
    log = tmp_path / "log"
    second = "#Fields: date time cs-uri-stem c-ip sc-status\n"
    body = (HEADING + iis() * 700 + second + "2026-12-24 10:00:00 /#Fields: 203.0.113.5 200\n" * 3000).encode()
    log.write_bytes(body)
    assert collect(log, [], 1) == [second.strip()]


@pytest.mark.parametrize("shift", range(0, 12))
def test_a_heading_across_two_blocks_is_found(tmp_path, shift):
    log, heading = tmp_path / "log", b"#Fields: date time cs-uri-stem c-ip sc-status\n"
    first = b"#Version: 1.0\n"
    log.write_bytes(first + heading + b"x" * (65536 - len(heading) + shift - 1) + b"\n")
    assert collect(log, [], 1) == [heading.decode().strip()]


def test_filling_with_lines_behind_it_is_skipped(tmp_path):
    log = tmp_path / "log"
    log.write_bytes(iis("/one").encode() + b"\0" * 150_000 + iis("/two").encode())
    got = []
    for line in follow(str(log), from_start=True, poll=0.001, stop=lambda: True):
        got.append(line)
    assert ["/one" in got[0], "/two" in got[1], len(got)] == [True, True, 2]


def test_other_logs_are_followed_as_before(tmp_path):
    log = tmp_path / "log"
    log.write_text("old\n")
    assert collect(log, [(4, b"new\n")], 1) == ["new"]


def test_panel_reads_a_long_iis_log(tmp_path):
    log = tmp_path / "log"
    heading = "#Fields: date time cs-uri-stem c-ip sc-status\n"
    log.write_bytes((heading + "2026-12-24 10:00:00 /page 203.0.113.5 200\n" * 60_000).encode() + b"\0" * 5000)
    traffic = Traffic(str(log))
    seen = traffic.since(0)
    traffic.close()
    assert seen["partial"] and seen["parsed"] > 100 and seen["unparsed"] == 0


# -- AWS load balancers ------------------------------------------------------------------- #

@pytest.mark.parametrize("line", [
    elb(), elb(kind=""),                                        # Application and Classic
    elb(client="[203.0.113.5]:4711"),
    elb().split(" ECDHE")[0]])
def test_load_balancers(line):
    ev = parse_line(line)
    assert (ev.ip, ev.method, ev.path, ev.status, ev.size, ev.ua) == (
        "203.0.113.5", "GET", "/a?b=1", 404, 366, "Mozilla/5.0 (X; Y)")
    assert int(ev.time.timestamp()) == START.timestamp()


@pytest.mark.parametrize("client, ip", [
    ("2001:db8::1:4711", "2001:db8::1"), ("[2001:db8::1]:4711", "2001:db8::1")])
def test_load_balancer_ipv6(client, ip):
    assert parse_line(elb(client=client)).ip == ip


@pytest.mark.parametrize("target, method, path", [
    ("GET http://example.com:80 HTTP/1.1", "GET", "/"),
    ("GET https://example.com:443/go?to=https://example.org/ HTTP/1.1", "GET", "/go?to=https://example.org/"),
    ("GET wss://example.com:443/chat HTTP/1.1", "GET", "/chat"),
    ("- http://example.com:80- -", "", "-"), ("- - - ", "", "-")])
def test_load_balancer_requests(target, method, path):
    ev = parse_line(elb(target))
    assert (ev.method, ev.path) == (method, path)


def test_a_request_the_balancer_could_not_read_is_quiet():
    assert LogAnalyzer().feed_lines([elb("- http://example.com:80- -", status="400")]) == []


@pytest.mark.parametrize("target, ua", [
    ("/?q=<script>alert(1)</script>", "Mozilla/5.0 X"),
    ('/?q="><script>alert(1)</script>', "Mozilla/5.0 X"),       # a raw quote
    (r'/?q=\x22><script>alert(1)</script>', "Mozilla/5.0 X"),
    ("/?q=<script>alert(1)</script>\\", "Mozilla/5.0 X"),       # would escape the closing quote
    ("/", 'x"y <script>alert(1)</script>'), ("/", "<script>alert(1)</script>\\")])
def test_quotes_and_backslashes_cannot_hide_an_attack(target, ua):
    a = LogAnalyzer()
    assert "script_tag" in names(a.feed_lines([elb(f"GET https://example.com:443{target} HTTP/1.1", ua)]))
    assert a.unparsed_lines == 0


@pytest.mark.parametrize("line", [
    elb(status="-"), elb(client="-"), elb(client="host:1"), elb().replace('"', ""), "2026-12-24T10:00:00.1Z started"])
def test_other_balancer_lines_are_counted_as_unread(line):
    a = LogAnalyzer()
    assert a.feed_lines([line]) == [] and a.unparsed_lines == 1


# -- both --------------------------------------------------------------------------------- #

def test_command_line(tmp_path, capsys):
    log = tmp_path / "log"
    for text in (HEADING + iis("/x", "q=<script>alert(1)</script>"), elb("GET https://example.com:443/?q=<script>alert(1)</script> HTTP/1.1")):
        log.write_text(text)
        assert main(["logs", str(log), "--json"]) == 1
        out = capsys.readouterr()
        assert "script_tag" in out.out and "ip:203.0.113.5" in out.out and out.err == ""


@pytest.mark.parametrize("line", [
    iis("/" + "a+" * 200_000), iis("/x", "-+" * 200_000), "2026-12-24 " + "a " * 200_000,
    elb("GET " + '" ' * 200_000), elb("GET /" + '\\"' * 200_000), elb(ua='" "' * 200_000), elb(ua="\\" * 400_001),
    "a " * 200_000, "2026-12-24T10:00:00Z " * 20_000], ids=range(9))
def test_hostile_lines_stay_fast(line):
    started = time.perf_counter()
    LogAnalyzer().feed_lines([line])
    assert time.perf_counter() - started < 2
