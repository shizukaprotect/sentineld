"""JSON access logs, clients behind proxies, and slow or distributed password guessing."""
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from sentineld.agents import AgentContext
from sentineld.agents.infra_security import LogAgent
from sentineld.cli import main
from sentineld.live import LiveAnalyzer
from sentineld.log_analyzer import LogAnalyzer, LogEvent, parse_line
from sentineld.log_formats import client_address, parse_networks, parse_time
from sentineld.logins import LoginWatch, outcome

START = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
STAMP = START.timestamp()


def names(findings):
    return {f.technique for f in findings}


# -- JSON ----------------------------------------------------------------------------- #

NGINX = {"time": "2026-12-24T13:00:00+03:00", "remote_addr": "203.0.113.5", "request_method": "GET",
         "request_uri": "/a?b=1", "status": "404", "body_bytes_sent": "12", "http_user_agent": "UA", "http_referer": "R"}
CADDY = {"level": "info", "ts": STAMP, "msg": "handled request", "status": 404, "size": 12,
         "request": {"remote_ip": "203.0.113.5", "client_ip": "203.0.113.5", "method": "GET", "host": "x", "uri": "/a?b=1",
                     "headers": {"User-Agent": ["UA"], "Referer": ["R"]}},
         "resp_headers": {"Server": ["Caddy"]}}
TRAEFIK = {"ClientAddr": "203.0.113.5:4711", "ClientHost": "203.0.113.5", "RequestMethod": "GET", "RequestPath": "/a?b=1",
           "DownstreamStatus": 404, "DownstreamContentSize": 12, "request_User-Agent": "UA", "request_Referer": "R",
           "StartUTC": "2026-12-24T10:00:00.123456789Z"}
CLOUDFLARE = {"ClientIP": "203.0.113.5", "ClientRequestMethod": "GET", "ClientRequestURI": "/a?b=1",
              "EdgeResponseStatus": 404, "EdgeResponseBytes": 12, "ClientRequestUserAgent": "UA",
              "ClientRequestReferer": "R", "EdgeStartTimestamp": int(STAMP) * 10**9}


@pytest.mark.parametrize("record", [NGINX, CADDY, TRAEFIK, CLOUDFLARE])
def test_json_logs(record):
    ev = parse_line(json.dumps(record) + "\n")
    assert (ev.ip, ev.method, ev.path, ev.status, ev.size, ev.ua, ev.referer) == (
        "203.0.113.5", "GET", "/a?b=1", 404, 12, "UA", "R")
    assert int(ev.time.timestamp()) == STAMP


@pytest.mark.parametrize("fields, method, path", [
    ({"request": "POST /x?q=1 HTTP/1.1"}, "POST", "/x?q=1"),
    ({"request": "GET /x?q=1 HTTP/1.1", "uri": "/index.php"}, "GET", "/x?q=1"),     # $uri was rewritten
    ({"uri": "/x", "args": "q=1", "method": "GET"}, "GET", "/x?q=1"),
    ({"url": "https://example.com/x?q=1"}, "-", "/x?q=1"),
    ({"request": "\x16\x03\x01", "request_uri": "", "request_method": ""}, "", "\x16\x03\x01"),
])
def test_where_the_request_is_found(fields, method, path):
    ev = parse_line(json.dumps({"remote_addr": "", "ip": "203.0.113.5", "status": 200, **fields}))
    assert (ev.ip, ev.method, ev.path) == ("203.0.113.5", method, path)


def test_a_log_without_methods_is_not_malformed():
    a = LogAnalyzer()
    assert a.feed_lines(['{"ip": "203.0.113.5", "path": "/", "status": 200}']) == [] and a.parsed_lines == 1


@pytest.mark.parametrize("line", [
    "{", "{}", "[1]", '{"level": "info", "msg": "started"}', '{"ip": "1.1.1.1", "status": 200}',
    '{"ip": "1.1.1.1", "path": "/", "status": "ok"}', '{"ip": "1.1.1.1", "path": "/", "status": 1e999}',
    '{"a":' * 50_000, '{"request": {"headers": 5}}'])
def test_other_json_is_counted_as_unread(line):
    a = LogAnalyzer()
    assert a.feed_lines([line]) == [] and a.unparsed_lines == 1


def test_a_quote_cannot_hide_a_request():
    """Without escape=json, nginx writes a quote as \\x22, which is not JSON."""
    line = r'{"remote_addr":"203.0.113.5","request":"GET /?q=\x22><script>alert(1)</script> HTTP/1.1","status":200}'
    assert "script_tag" in names(LogAnalyzer().feed_lines([line]))


@pytest.mark.parametrize("value", [
    "24/Dec/2026:13:00:00 +0300", "2026-12-24T10:00:00Z", "2026-12-24T13:00:00.000+0300", "2026-12-24 10:00:00,5",
    STAMP, str(STAMP), int(STAMP) * 1000, int(STAMP) * 10**6, int(STAMP) * 10**9])
def test_times(value):
    assert int(parse_time(value).timestamp()) == STAMP


@pytest.mark.parametrize("value", ["", "-", None, "nan", "inf", -5, "2026-13-45T10:00:00Z", True and "x", "9" * 5000])
def test_times_that_are_not(value):
    assert parse_time(value) is None


# -- behind a proxy ---------------------------------------------------------------------- #

NETS = parse_networks(["10.0.0.0/8", "2001:db8::/32"])


@pytest.mark.parametrize("peer, forwarded, client", [
    ("10.0.0.1", "203.0.113.5", "203.0.113.5"),
    ("10.0.0.1", "198.51.100.1, 203.0.113.5", "203.0.113.5"),       # the client wrote the first one
    ("10.0.0.1", "198.51.100.1, 203.0.113.5, 10.0.0.2", "203.0.113.5"),
    ("203.0.113.9", "198.51.100.1", "203.0.113.9"),                 # not our proxy
    ("10.0.0.1", "203.0.113.5, junk", "10.0.0.1"),
    ("10.0.0.1", "", "10.0.0.1"),
    ("10.0.0.1", "10.0.0.7, 10.0.0.2", "10.0.0.7"),                 # an internal client
    ("::ffff:10.0.0.1", "203.0.113.5:4711", "203.0.113.5"),
    ("2001:db8::1", '"[2001:DB9::5]:443"', "2001:db9::5"),
    ("host.internal", "203.0.113.5", "host.internal"),
])
def test_client_address(peer, forwarded, client):
    assert client_address(peer, forwarded, NETS) == client


def test_forwarded_header_in_both_formats():
    main_format = '10.0.0.1 - - [24/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "UA" "203.0.113.5"'
    as_json = json.dumps({**NGINX, "remote_addr": "10.0.0.1", "http_x_forwarded_for": "203.0.113.5"})
    for line in (main_format, as_json):
        assert parse_line(line).ip == "10.0.0.1"                    # only if asked to
        assert parse_line(line, NETS).ip == "203.0.113.5"
        assert LiveAnalyzer(trusted_proxies=["10.0.0.0/8"], enum_distinct_paths=1).feed(line)[0]["ip"] == "203.0.113.5"


def test_command_line(tmp_path, capsys):
    log = tmp_path / "log"
    log.write_text(json.dumps({**NGINX, "remote_addr": "10.0.0.1", "http_x_forwarded_for": "203.0.113.5",
                               "request_uri": "/?q=<script>"}))
    assert main(["logs", str(log), "--json", "--trusted-proxy", "10.0.0.0/8"]) == 1
    assert "ip:203.0.113.5" in capsys.readouterr().out
    assert main(["logs", str(log), "--trusted-proxy", "10.0.0"]) == 2


# -- password guessing -------------------------------------------------------------------- #

@pytest.mark.parametrize("method, path, status, expected", [
    ("POST", "/login", 401, True), ("POST", "/login.php?next=/", 403, True), ("POST", "/users/sign_in", 401, True),
    ("POST", "/api/v1/auth/login", 401, True), ("POST", "/oauth/token", 401, True), ("POST", "/user-login/", 401, True),
    ("GET", "/admin/users", 401, True), ("GET", "/admin?tab=1", 401, True),
    ("POST", "/wp-login.php", 200, True), ("POST", "/wp-login.php", 302, False),
    ("POST", "/login", 302, False), ("GET", "/admin/", 200, False),
    ("GET", "/login", 200, None), ("GET", "/wp-login.php", 200, None), ("GET", "/admin/", 403, None),
    ("POST", "/auth/refresh", 401, None), ("GET", "/api/auth/session", 401, None), ("GET", "/api/session", 401, None),
    ("POST", "/api/orders", 401, None), ("GET", "/blog/login-tips", 401, None), ("POST", "/login", 500, None),
])
def test_what_a_refused_login_looks_like(method, path, status, expected):
    result = outcome(method, path, status)
    assert (result and result[1]) == expected


def login(ip, minutes, status=401, path="/login", method="POST"):
    return LogEvent(ip, START + timedelta(minutes=minutes), method, path, status, 0, ua="Mozilla/5.0 X")


def test_slow_guessing_from_one_address():
    a = LogAnalyzer()
    found = [f for i in range(40) for f in a.feed_event(login("203.0.113.5", i * 15))]
    assert [f.technique for f in found] == ["password_guessing"]                # once, not on every try
    assert found[0].tags == ["ip:203.0.113.5"]


def test_live_monitoring_survives_long_silences():
    live, line = LiveAnalyzer(login_window_seconds=86_400, idle_after=60), '{{"ip":"203.0.113.5","time":{},"method":"POST","path":"/login","status":401}}'
    alerts = [a for i in range(20) for a in live.feed(line.format(STAMP + i * 3600))]
    assert [(a["technique"], a["ip"]) for a in alerts] == [("password_guessing", "203.0.113.5")]


def test_one_try_from_each_of_many_addresses():
    a = LogAnalyzer()
    found = [f for i in range(60) for f in a.feed_event(login(f"198.51.100.{i}", i))]
    assert [(f.technique, f.tags) for f in found] == [("credential_spray", [])]
    live = LiveAnalyzer()
    line = '{{"ip":"198.51.100.{0}","time":{1},"method":"POST","path":"/login","status":401}}'
    assert [x["ip"] for i in range(60) for x in live.feed(line.format(i, STAMP + i))] == ["-"]


def test_a_busy_site_is_not_a_spray():
    """300 visitors get in, 60 mistype first, 60 give up."""
    a, found = LogAnalyzer(), []
    for i in range(300):
        for ip, status in ((f"a{i}", 401 if i % 5 == 0 else 302), (f"a{i}", 302), (f"b{i}", 401 if i % 5 == 0 else 302)):
            found += a.feed_event(login(ip, i / 2, status))
    assert found == []


def test_a_forgetful_user_is_quiet():
    a = LogAnalyzer()
    assert [f for day in range(30) for i in range(5)
            for f in a.feed_event(login("u", day * 1440 + i, 302 if i == 4 else 401))] == []


def test_a_new_attack_is_reported_again():
    watch = LoginWatch(window=3600, failures=3)

    def attack(start, one):
        ips = ["x"] * 3 if one else [f"x{i}" for i in range(3)]
        return [watch.feed(ip, START + timedelta(seconds=start + i), "POST", "/login", 401) for i, ip in enumerate(ips)][-1]
    assert attack(0, False) == attack(9000, False) == (0, 3)
    assert attack(18_000, True) == attack(27_000, True) == (3, 0)


def test_login_memory_is_bounded_and_the_counts_hold():
    watch = LoginWatch(window=1000, failures=5, max_clients=50)
    for i in range(5000):
        watch.feed(f"h{i * 7919 % 400}", START + timedelta(seconds=i * 3), "POST", "/login", 302 if i % 3 else 401)
        kind = watch._kinds["login"]
        assert len(kind.clients) <= 50
        assert kind.succeeded == sum(c.succeeded for c in kind.clients.values())
        assert kind.failing == sum(bool(c.refused) and not c.succeeded for c in kind.clients.values())


def test_agent_team_names_a_spray(tmp_path):
    log = tmp_path / "log"
    log.write_text("\n".join(json.dumps({"ip": f"198.51.100.{i}", "ts": STAMP + i, "method": "POST", "uri": "/login",
                                         "status": 401}) for i in range(30)))
    out = LogAgent().run(AgentContext(tmp_path, logs=[log]))
    assert [(f.rule, f.message.split(":")[0]) for f in out.findings] == [("LOG-AUTH", "many addresses")]


@pytest.mark.parametrize("line", [
    '{"ip":"1.1.1.1","status":401,"method":"POST","path":"' + "/a-" * 60_000 + '"}',
    '{"ip":"1.1.1.1","status":401,"path":"/","x":"' + "\\x2" * 60_000 + '"}',
    '{"ip":"1.1.1.1","status":200,"path":"/","time":"' + "1" * 200_000 + '"}',
])
def test_hostile_lines_stay_fast(line):
    started = time.perf_counter()
    LogAnalyzer().feed_lines([line])
    assert time.perf_counter() - started < 2
