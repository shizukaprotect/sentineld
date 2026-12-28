"""Access logs of proxies, load balancers, CDNs and application servers, and what stands in front of a line."""
import json
import time
from datetime import datetime, timezone

import pytest

from sentineld.cli import main
from sentineld.live import LiveAnalyzer, follow
from sentineld.log_analyzer import LogAnalyzer, parse_line
from sentineld.log_formats import W3CReader, parse_networks
from sentineld.panel import Traffic

STAMP = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc).timestamp()
CLOCK = "[24/Dec/2026:10:00:00 +0000]"
NETS = parse_networks(["10.0.0.0/8"])
XSS = "/?q=<script>alert(1)</script>"


def names(findings):
    return {f.technique for f in findings}


def seen(line, trusted=()):
    ev = parse_line(line + "\n", trusted)
    return ev and (ev.ip, ev.method, ev.path, ev.status, ev.size, ev.referer, ev.ua)


def clf(request="GET /a?b=1 HTTP/1.1", status="404", start="203.0.113.5 - -", ua="UA", more=""):
    return f'{start} {CLOCK} "{request}" {status} 12 "R" "{ua}"{more}'


def haproxy(request="GET /a?b=1 HTTP/1.1", captured="", cookies="- -", status="404", more="", client="203.0.113.5:4711"):
    return (f'{client} [24/Dec/2026:10:00:00.123] web~ app/app1 10/0/30/69/109 {status} 2750 {cookies} ---- '
            f'1/1/1/1/0 0/0 {captured}"{request}"{more}')


def envoy(request="GET /a?b=1 HTTP/1.1", status="404", forwarded="-", ua="UA", number="0123-ab", host="example.com"):
    return (f'[2026-12-24T10:00:00.123Z] "{request}" {status} NR 0 366 5 4 "{forwarded}" "{ua}" "{number}" "{host}" '
            '"10.0.0.9:8080"')


def istio(client="203.0.113.5:4711", name="-", **fields):
    return (envoy(**fields).replace(" NR ", ' NR route_not_found - "-" ')
            + f" outbound|8080||app.shop.svc.cluster.local 10.0.0.2:5 10.0.0.2:8443 {client} {name} default")


def squid(url="http://example.com/a?b=1", status="404", method="GET", tail="- HIER_DIRECT/192.0.2.1 text/html"):
    return f"{STAMP:.3f}     45 203.0.113.5 TCP_MISS/{status} 366 {method} {url} {tail}"


def uvicorn(request="GET /a?b=1 HTTP/1.1", status="404 Not Found"):
    return f'INFO:     203.0.113.5:4711 - "{request}" {status}'


def cloudfront(stem="/a", query="b=1", ua="Mozilla/5.0%20(X;%20Y+1)", forwarded="-", status="404"):
    return "\t".join(["2026-12-24", "10:00:00", "FRA56-P1", "366", "203.0.113.5", "GET", "d1.cloudfront.net", stem, status,
                      "https://example.com/r", ua, query, "-", "Miss", "ID==", "example.com", "https", "23", "0.001",
                      forwarded, "TLSv1.3", "TLS_AES_128_GCM_SHA256", "Miss", "HTTP/2.0", "-", "-", "4711", "0.001",
                      "Miss", "text/html", "78", "-", "-"])


CLOUDFRONT_HEADING = (
    "#Version: 1.0\n#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) "
    "cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id x-host-header cs-protocol cs-bytes time-taken "
    "x-forwarded-for ssl-protocol ssl-cipher x-edge-response-result-type cs-protocol-version fle-status fle-encrypted-fields "
    "c-port time-to-first-byte x-edge-detailed-result-type sc-content-type sc-content-len sc-range-start sc-range-end\n")
CADDY = "2026/12/24 10:00:00.123\tINFO\thttp.log.access.log0\thandled request\t" + json.dumps(
    {"request": {"remote_ip": "203.0.113.5", "method": "GET", "uri": "/a?b=1", "headers": {"User-Agent": ["UA"]}},
     "status": 404, "size": 366})


# -- every field that a format has arrives ---------------------------------------------------- #

@pytest.mark.parametrize("line, size, referer, ua", [
    (haproxy(), 2750, "", None),
    (haproxy(captured="{example.com|https://example.com/r|Mozilla/5.0 (X)} {} "), 2750, "https://example.com/r", "Mozilla/5.0 (X)"),
    (haproxy(more=" 0/0/0/0/0 example.com/TLSv1.3/TLS_AES_128_GCM_SHA256"), 2750, "", None),      # option httpslog
    (haproxy(request="GET https://example.com/a?b=1 HTTP/2.0"), 2750, "", None),
    (haproxy(cookies="id=a b c -"), 2750, "", None),
    (haproxy().replace('"', '\\"'), 2750, "", None),            # a syslog daemon escaped the quotes
    (istio(), 366, "", "UA"),
    (squid(), 366, "", None),
    (squid(tail=""), 366, "", None),
    (uvicorn(), 0, "", None),
    ("\x1b[32mINFO\x1b[0m:     203.0.113.5:4711 - \"\x1b[1mGET /a?b=1 HTTP/1.1\x1b[0m\" \x1b[31m404 Not Found\x1b[0m", 0, "", None),
    (cloudfront(), 366, "https://example.com/r", "Mozilla/5.0 (X; Y+1)"),
    (CADDY, 366, "", "UA"),
])
def test_text_formats(line, size, referer, ua):
    assert seen(line) == ("203.0.113.5", "GET", "/a?b=1", 404, size, referer, ua)


@pytest.mark.parametrize("line", [istio(), squid(), cloudfront(), CADDY, clf()])
def test_times(line):
    assert int(parse_line(line).time.timestamp()) == STAMP


def test_haproxy_writes_local_time():
    assert parse_line(haproxy()).time == datetime(2026, 12, 24, 10, 0, 0, 123000).astimezone()


def test_ipv6_clients():
    assert seen(haproxy(client="2001:db8::5:4711"))[0] == seen(istio(client="[2001:db8::5]:4711"))[0] == "2001:db8::5"


COMMON = ("203.0.113.5", "GET", "/a?b=1", 404, 12, "R", "UA")


@pytest.mark.parametrize("line", [
    clf(start="example.com:443 203.0.113.5 - -"), clf(start="example.com 203.0.113.5 - -"),    # vhost_combined
    clf(start="192.0.2.1:443 203.0.113.5 - -"),
    clf(start="203.0.113.5 example.com -"),                                                    # lighttpd
    clf(start="203.0.113.5:4711 - -"),                                                         # Hypercorn
    clf(start="198.51.100.1, 203.0.113.5 - -"),                                                # X-Forwarded-For
    clf(start="198.51.100.1, 198.51.100.2, 203.0.113.5 - -"),
    clf(more=' 7 "web@docker" "http://10.0.0.1:80" 3ms'),                                      # Traefik
    clf(more=" 345 0.004 [shop-web-80] [] 10.0.0.1:80 12 0.004 404 0123abcd"),                 # ingress-nginx
])
def test_variants_of_combined(line):
    assert seen(line) == COMMON


@pytest.mark.parametrize("prefix", [
    "Dec 24 10:00:00 web nginx: ", "<190>Dec  4 10:00:00 web nginx[12]: ", "Dec 24 10:00:00 nginx: ",
    "2026-12-24T10:00:00.123456+00:00 web httpd[1]: ", "<134>1 2026-12-24T10:00:00Z web app 12 - - ",
    '<134>1 2026-12-24T10:00:00Z web app 12 ID1 [a@1 b="c"] ', "2026-12-24T10:00:00.123456789Z ", "web-1  | ",
    "2026-12-24T10:00:00.123456789Z stdout F ", "[pod/web-5d/nginx] ", "web-1  | 2026-12-24T10:00:00.1Z ",
    "<134>2026-12-24T10:00:00Z cache-fra1 log[1]: "])
def test_prefixes(prefix):
    assert seen(prefix + clf()) == COMMON
    assert seen(prefix + clf(start="example.com:443 203.0.113.5 - -")) == COMMON
    for line in (haproxy(), istio(), squid(), uvicorn(), CADDY, json.dumps({"ip": "203.0.113.5", "path": "/", "status": 200})):
        assert seen(prefix + line)[0] == "203.0.113.5"


def test_syslog_without_a_program_name():
    assert seen("Dec 24 10:00:00 web " + clf()) == COMMON


def test_a_prefix_gives_the_time_that_a_line_lacks():
    assert parse_line(uvicorn()).time is None
    assert int(parse_line("2026-12-24T10:00:00.1Z " + uvicorn()).time.timestamp()) == STAMP


@pytest.mark.parametrize("record", [
    {"log": clf() + "\n", "stream": "stdout", "time": "2026-12-24T10:00:00.1Z"},
    {"MESSAGE": clf(), "__REALTIME_TIMESTAMP": str(int(STAMP) * 10**6), "_PID": "1"}])
def test_lines_inside_json(record):
    assert seen(json.dumps(record)) == COMMON


def test_other_messages_are_not_access_logs():
    """An app may log what a visitor typed."""
    assert seen(json.dumps({"level": "info", "message": clf(), "log": clf()})) is None


@pytest.mark.parametrize("record", [
    {"httpRequest": {"requestMethod": "GET", "requestUrl": "https://example.com/a?b=1", "status": 404, "responseSize": "12",
                     "userAgent": "UA", "remoteIp": "203.0.113.5", "referer": "R", "serverIp": "10.0.0.1"},
     "jsonPayload": {"statusDetails": "x"}, "timestamp": "2026-12-24T10:00:00.1Z"},                     # Google Cloud
    {"time": "2026-12-24T10:00:00Z", "category": "ApplicationGatewayAccessLog", "properties": {
        "clientIP": "203.0.113.5", "httpMethod": "GET", "requestUri": "/a", "requestQuery": "b=1", "httpStatus": 404,
        "sentBytes": 12, "userAgent": "UA", "referer": "R"}},
    {"TimeGenerated": "2026-12-24T10:00:00Z", "ClientIp": "203.0.113.5", "HttpMethod": "GET", "RequestUri": "/x",
     "OriginalRequestUriWithArgs": "/a?b=1", "HttpStatus": 404, "SentBytes": 12, "UserAgent": "UA", "Referer": "R"},
    {"time": "2026-12-24T10:00:00Z", "category": "FrontDoorAccessLog", "properties": {
        "socketIp": "203.0.113.5", "clientIp": "198.51.100.1", "httpMethod": "GET", "requestUri": "https://example.com:443/a?b=1",
        "httpStatusCode": "404", "responseBytes": "12", "userAgent": "UA", "referrer": "R"}},
    {"cliIP": "203.0.113.5", "reqMethod": "GET", "reqPath": "/a", "queryStr": "b=1", "statusCode": "404", "totalBytes": "12",
     "UA": "UA", "referer": "R", "reqTimeSec": f"{STAMP:.3f}"},                                          # Akamai
    {"timestamp": "2026-12-24T10:00:00+0000", "client_ip": "203.0.113.5", "request_method": "GET", "url": "/a?b=1",
     "response_status": 404, "response_body_size": 12, "request_user_agent": "UA", "request_referer": "R"},     # Fastly
    {"start_time": "2026-12-24T10:00:00.123Z", "method": "GET", "path": "/a?b=1", "response_code": 404, "bytes_sent": 12,
     "user_agent": "UA", "referer": "R", "downstream_remote_address": "203.0.113.5:4711"},               # Istio
    {"ip": "203.0.113.5", "requestTime": "24/Dec/2026:10:00:00 +0000", "httpMethod": "GET", "resourcePath": "/{proxy+}",
     "path": "/a?b=1", "status": "404", "responseLength": "12", "userAgent": "UA", "referer": "R"},      # API Gateway
    {"date": "2026-12-24", "time": "10:00:00", "x-edge-location": "FRA56", "c-ip": "203.0.113.5", "cs-method": "GET",
     "cs-uri-stem": "/a", "cs-uri-query": "b=1", "sc-status": "404", "sc-bytes": "12", "cs(User-Agent)": "UA",
     "cs(Referer)": "R"},                                                                               # CloudFront v2
])
def test_json_of_cloud_services(record):
    line = json.dumps(record)
    assert seen(line) == COMMON and int(parse_line(line).time.timestamp()) == STAMP


def test_values_that_a_cdn_encoded():
    akamai = {"cliIP": "203.0.113.5", "reqPath": "/", "statusCode": "200", "UA": "Mozilla%2F5.0+%28X%29", "referer": "https%3A%2F%2Fa"}
    assert seen(json.dumps(akamai))[5:] == ("https://a", "Mozilla/5.0 (X)")
    assert seen(cloudfront("/a+b%2520c", "x=%2527"))[2] == "/a+b%20c?x=%27"
    assert "double_encoding" not in names(LogAnalyzer().feed_lines([cloudfront("/", "x=a%2520b")]))


def test_a_duration_is_not_a_time():
    assert parse_line('{"ip": "203.0.113.5", "path": "/", "status": 200, "request_time": "0.004"}').time is None


def test_cloudfront_columns_follow_the_heading():
    a = LogAnalyzer()
    a.feed_lines([*CLOUDFRONT_HEADING.splitlines(), cloudfront(), cloudfront()])
    assert (a.parsed_lines, a.unparsed_lines) == (2, 0)
    reader = W3CReader()
    parse_line("#Fields: date time c-ip cs-uri-stem sc-status x-edge-location", w3c=reader)
    assert parse_line("2026-12-24\t10:00:00\t203.0.113.5\t/a\t200\tFRA56", w3c=reader).path == "/a"


@pytest.mark.parametrize("line", [
    clf('GET /a HTTP/1.1', more="").replace('"R" "UA"', '"" "" 4711 123 "web" "app" "app1" 1 2 3'),       # HAProxy, clf
    uvicorn("GET /a HTTP/1.1"), haproxy()])
def test_a_missing_user_agent_column_is_no_finding(line):
    assert LogAnalyzer().feed_lines([line]) == []


@pytest.mark.parametrize("line", [
    haproxy("<BADREQ>", status="400"), envoy("- - HTTP/1.1", status="400"), envoy("- - -", status="0"),
    squid("error:transaction-end-before-headers", method="NONE", status="000")])
def test_requests_that_nobody_could_read_are_quiet(line):
    a = LogAnalyzer()
    assert a.feed_lines([line]) == [] and a.parsed_lines == 1


# -- Envoy names no client -------------------------------------------------------------------- #

def test_envoy_client_comes_from_named_proxies_only():
    line = envoy(forwarded="198.51.100.1,203.0.113.5,10.0.0.2")
    assert parse_line(line).ip == "-"
    assert parse_line(line, NETS).ip == "203.0.113.5"
    assert parse_line(envoy(forwarded="198.51.100.1,203.0.113.5"), NETS).ip == "203.0.113.5"
    assert parse_line(envoy(), NETS).ip == parse_line(envoy(forwarded="x"), NETS).ip == "-"


def test_unnamed_clients_are_not_counted_as_one():
    lines = [envoy(f"POST /login?{i} HTTP/1.1", "401") for i in range(200)] + [envoy(f"GET /{i} HTTP/1.1") for i in range(200)]
    a = LogAnalyzer()
    a.feed_lines(lines)
    assert a.summary() == [] and a.parsed_lines == 400
    assert "script_tag" in names(a.feed_lines([envoy(f"GET {XSS} HTTP/1.1")]))


# -- a visitor cannot write the log ----------------------------------------------------------- #

FAKE = '" 200 5 "-" "-'


@pytest.mark.parametrize("line", [
    clf(f'GET /login?a={FAKE} HTTP/1.1', "401"),                                    # spaces and quotes, as they came
    clf(f'GET /login?a= HTTP/1.1{FAKE} HTTP/1.1', "401"),
    clf(f'GET /login?a= HTTP/1.1{FAKE}" 7 "web" "http://x" 3ms HTTP/2.0', "401"),
    clf('GET /login?a= HTTP/1.1', "-").replace('"R"', '" 200 5'),
    envoy('GET /login?a=" 200 - 0 5 5 4 "-" "-" HTTP/1.1', "401")])
def test_a_status_in_the_request_is_not_believed(line):
    ev = parse_line(line)
    assert ev.status != 200 and ev.path.startswith("/login?a=") and ev.ip in ("203.0.113.5", "-")


@pytest.mark.parametrize("line", [
    haproxy(f"GET /?a={FAKE.replace(chr(34), '#22')} HTTP/1.1", "{x#22 200 5} "),
    haproxy(cookies='a=" 200 5 "GET / HTTP/1.1" -'),
    istio(ua=f'x" "id" "h" "10.0.0.9:1" a b c 198.51.100.1:1 - r {FAKE}'),
    istio(forwarded='198.51.100.1" "ua" "id" "h" "u'),
    squid("http://example.com/ - HIER_DIRECT/198.51.100.1 text/html TCP_MISS/200"),
    uvicorn('GET /?a=" 200 OK HTTP/1.1'),
    clf('GET /?a=" HTTP/1.1'), clf(ua='x" 200 5 "-" "-'), clf(ua="x\\"),
    clf(start="203.0.113.5 198.51.100.1 -"),                                        # lighttpd logs the Host header
    clf(start="203.0.113.5 [2001:db8::1] -"),
    clf(start="203.0.113.5 - 198.51.100.1 - - [x] y"),                              # user names may hold anything but quotes
    cloudfront("/a%09b", "c%0Ad", forwarded="198.51.100.1")])
def test_client_and_status_are_the_servers(line):
    assert seen(line)[0] == "203.0.113.5" and seen(line)[3] == 404


@pytest.mark.parametrize("user", [" ", "   ", "a" * 5000, " [x] " * 500, "- [24/Dec/2026:10:00:00 +0000] x"])
def test_a_user_name_cannot_hide_a_request(user):
    assert seen(clf(start=f"203.0.113.5 - {user}")) == COMMON


def test_quotes_in_x_forwarded_for_name_no_client():
    line = envoy(forwarded='198.51.100.1" "ua" "id" "h" "u,203.0.113.5')
    assert parse_line(line, NETS).ip == "-"


def test_a_host_header_with_an_address_is_not_the_client():
    a = LogAnalyzer()
    assert a.parse(clf(start="example.com 203.0.113.5 - -")).ip == "203.0.113.5"
    assert a.parse(clf(start="198.51.100.1 203.0.113.5 - -")).ip == "203.0.113.5"


def test_a_header_cannot_pose_as_a_field():
    caddy = {"request": {"remote_ip": "203.0.113.5", "method": "POST", "uri": "/login",
                         "headers": {"Method": ["GET"], "Status": ["200"], "User-Agent": ["UA"]}}, "status": 401}
    traefik = {"ClientHost": "203.0.113.5", "DownstreamStatus": 401, "RequestMethod": "POST", "RequestPath": "/login",
               "request_Method": "GET", "request_Uri": "/x", "request_Status": "200", "request_User-Agent": "UA"}
    for record in (caddy, traefik):
        assert seen(json.dumps(record)) == ("203.0.113.5", "POST", "/login", 401, 0, "", "UA")


@pytest.mark.parametrize("line", [
    haproxy(f"GET {XSS} HTTP/1.1"), haproxy(f"GET {XSS} HTTP/1.1")[:-12],           # cut off by syslog
    haproxy(f"GET /{'a' * 900}{XSS} HTTP/1.1", cookies='a="b -'), haproxy(captured="{Mozilla/5.0 <script>alert(1)</script>} "),
    haproxy(f"GET {XSS} HTTP/1.1", more=' 0/0/0/0/0 x"y/TLSv1.3/A'),
    envoy(f"GET {XSS} HTTP/1.1"), envoy(f'GET {XSS}" x HTTP/1.1'), envoy(ua='"<script>alert(1)</script>'),
    istio(ua="<script>alert(1)</script>"), squid("http://example.com" + XSS), squid("http://example.com/a b" + XSS),
    uvicorn(f"GET {XSS} HTTP/1.1"), uvicorn(f'GET /?a="{XSS} HTTP/1.1'),
    cloudfront("/", "q=%3Cscript%3Ealert(1)%3C/script%3E"), cloudfront("/", "q=%253Cscript%253Ealert(1)%253C/script%253E"),
    cloudfront(ua="%3Cscript%3Ealert(1)%3C/script%3E"), "Dec 24 10:00:00 web nginx: " + clf(f"GET {XSS} HTTP/1.1"),
    clf(f'GET /?a="{XSS[1:]} HTTP/1.1'), clf(f'GET /?a= HTTP/1.1{FAKE}{XSS} HTTP/1.1'), clf(ua='"<script>alert(1)</script>'),
    clf(ua="<script>alert(1)</script>\\")])
def test_attacks_are_found_whatever_surrounds_them(line):
    a = LogAnalyzer()
    assert "script_tag" in names(a.feed_lines([line])) and a.unparsed_lines == 0


@pytest.mark.parametrize("line", [
    "203.0.113.5:4711 [24/Dec/2026:10:00:00.123] web app/app1 0/0/5007 212 -- 0/0/0/0/3 0/0",       # HAProxy, TCP
    "203.0.113.5:4711 [24/Dec/2026:10:00:00.123] web/1: SSL handshake failure", haproxy(client="somebody:1"),
    "Dec 24 10:00:00 web nginx: started", "Dec 24 10:00:00 web systemd[1]: Started nginx.", "web-1  | ready",
    "INFO:     Application startup complete.", "2026/12/24 10:00:00.123\tINFO\tserving\tinitial configuration\t{}",
    "[2026-12-24T10:00:00.123Z] started", squid().replace("203.0.113.5", "somebody"), "1 2 3",
    cloudfront().replace("203.0.113.5", "somebody"), "Dec 24 10:00:00 " * 9, '{"stream": "stdout", "log": "ready\\n"}',
    '{"stream": 1, "log": 2}', '{"MESSAGE": [1]}', '{"httpRequest": {"status": 200}}', '{"properties": 1}'])
def test_other_lines_are_counted_as_unread(line):
    a = LogAnalyzer()
    assert a.feed_lines([line]) == [] and a.unparsed_lines == 1


_LONG = 100_000


@pytest.mark.parametrize("line", [
    make(filler) for filler in ("a" * _LONG, '" ' * (_LONG // 2), '" "' * (_LONG // 3), "\\" * _LONG, "{" * _LONG, '" 200 5 ' * (_LONG // 8),
                                " HTTP/1.1\" 200 5 " * (_LONG // 16), "[x] " * (_LONG // 4), " " * _LONG, "a, " * (_LONG // 3), "|{} " * (_LONG // 4))
    for make in (lambda f: haproxy(f"GET /{f} HTTP/1.1"), lambda f: haproxy(captured="{" + f + "} "), lambda f: haproxy(cookies=f),
                 lambda f: envoy(f"GET /{f} HTTP/1.1"), lambda f: istio(ua=f), lambda f: envoy(forwarded=f), lambda f: squid(f),
                 lambda f: uvicorn(f"GET /{f} HTTP/1.1"), lambda f: cloudfront(ua=f), lambda f: clf(f"GET /{f} HTTP/1.1"),
                 lambda f: clf(ua=f), lambda f: clf(start=f), lambda f: clf(start="203.0.113.5 - " + f), lambda f: f, lambda f: "Dec 24 10:00:00 " + f, lambda f: "web | " + f)],
    ids=lambda line: "")
def test_long_lines_stay_fast(line):
    started = time.process_time()
    parse_line(line, NETS)
    assert time.process_time() - started < 0.5


# -- where lines are read ---------------------------------------------------------------------- #

def test_command_line_follow_and_panel(tmp_path, capsys):
    log = tmp_path / "log"
    log.write_text(CLOUDFRONT_HEADING + cloudfront() + "\n")
    assert [x[:13] for x in follow(str(log), poll=0.001, stop=lambda: True)] == ["#Fields: date"]
    log.write_text("\n".join([haproxy(f"GET {XSS} HTTP/1.1"), istio(), squid(), uvicorn()]) + "\n")
    assert main(["logs", str(log), "--json", "--min-severity", "MEDIUM"]) == 1
    out = capsys.readouterr()
    assert "ip:203.0.113.5" in out.out and out.err == ""
    traffic = Traffic(str(log))
    state = traffic.since(0)
    traffic.close()
    assert (state["parsed"], state["unparsed"]) == (4, 0) and state["alerts"][0]["ip"] == "203.0.113.5"
    live = LiveAnalyzer(trusted_proxies=["10.0.0.0/8"])
    assert live.feed(envoy(f"GET {XSS} HTTP/1.1", forwarded="203.0.113.5,10.0.0.2"))[0]["ip"] == "203.0.113.5"
