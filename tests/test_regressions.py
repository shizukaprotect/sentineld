"""Bugs fixed in 1.1.0. Each test fails on 1.0.0."""
import json
import time

import pytest

from sentineld import LogAnalyzer, NetSentry, scan_payload, scan_request
from sentineld.cli import main

PREFIX = '203.0.113.9 - - [24/Dec/2026:10:00:01 +0300] '


def techniques(findings):
    return {f.technique for f in findings}


def from_log(*lines):
    a = LogAnalyzer()
    a.feed_lines([PREFIX + x for x in lines])
    return techniques(a.summary())


@pytest.mark.parametrize("path", ["/item?x=1&id=5", "/shop?page=2&cat=7", "/cb?phone=%2B905551112233"])
def test_ordinary_requests_are_clean(path):
    assert scan_request("GET", path) == []


def test_locale_in_user_agent_is_clean():
    assert scan_request("GET", "/", {"User-Agent": "Mozilla/5.0 (Windows; U; id-ID)"}) == []


@pytest.mark.parametrize("path", ["/?h=1;id", "/?h=1%26%26cat%20/x", "/?h=a|whoami", "/?h=%60id%60"])
def test_command_chaining_still_detected(path):
    assert "shell_metachars" in techniques(scan_request("GET", path))


@pytest.mark.parametrize("path", [
    "/api?fields=name|id",
    "/x?sort=name|id",
    "/cb?cols=user|id|email",
    "/item?x=1&id=5",
])
def test_pipe_in_field_names_is_below_medium(path):
    """Field-list pipes must not trip --min-severity MEDIUM."""
    from sentineld import Severity
    assert all(f.severity < Severity.MEDIUM for f in scan_request("GET", path))


@pytest.mark.parametrize("value", ["|id|", "name|id", "fields=name|id"])
def test_ambiguous_pipe_id_is_low_not_medium(value):
    from sentineld import Severity, scan_payload
    findings = scan_payload(value)
    assert all(f.severity <= Severity.LOW for f in findings)


@pytest.mark.parametrize("value", ["127.0.0.1|id", "ip=10.0.0.5 | ls", "localhost|cat", "ip=8.8.8.8%7Cid"])
def test_command_after_an_address_is_medium(value):
    from sentineld import Severity
    assert max(f.severity for f in scan_payload(value)) == Severity.MEDIUM


@pytest.mark.parametrize("value", ["| 10.0.0.1 | host |", "myhost.localhost2|id", "v1.2.3.4x|id", "user.name|id"])
def test_lists_and_tables_with_addresses_stay_low(value):
    from sentineld import Severity
    assert all(f.severity <= Severity.LOW for f in scan_payload(value))


@pytest.mark.parametrize("path, body", [
    ("/file?name=../config.php", None), ("/file?a=1&name=..%2Fconfig.php", None), ("/file?name=../secret", None),
    ("/", '{"file": "../config.php"}'), ("/", "a=1&file=../config.php")])
def test_one_step_up_in_a_parameter(path, body):
    from sentineld import Severity
    found = [f.severity for f in scan_request("POST", path, None, body) if f.technique == "dot_dot_slash"]
    assert found == [Severity.MEDIUM]


@pytest.mark.parametrize("path", [
    "/page?img=../images/logo.png", "/page?css=../a/site.css&v=2", "/docs/../README.md", "/a?q=wait...+/+what", "/a?q=1../2"])
def test_ordinary_relative_paths_are_below_medium(path):
    from sentineld import Severity
    assert all(f.severity < Severity.MEDIUM for f in scan_request("GET", path))


def test_waitfor_delay_has_no_parenthesis():
    assert "sql_functions" in techniques(scan_payload("1; WAITFOR DELAY '0:0:5'"))


@pytest.mark.parametrize("value", ["${jndi:ldap://x/a}", "${${lower:j}ndi:ldap://x/a}", "${${::-j}ndi:rmi://x}"])
def test_jndi_in_any_header(value):
    assert "jndi_lookup" in techniques(scan_request("GET", "/", {"X-Api-Version": value}))


@pytest.mark.parametrize("payload", [
    "UNION/**/SELECT", "un/**/ion select", "/*!50000UNION*/ /*!50000SELECT*/", "/*!50000UNION/**/SELECT*/"])
def test_comment_evasion(payload):
    assert "union_select" in techniques(scan_payload(payload))


@pytest.mark.slow
@pytest.mark.parametrize("unit", [
    "{{", "${", "/* ", "/*!", " ", "<svg ", "<img ", "on", "%25", "$(",
    # decoding
    "&#", "&lt;", "\\u003c", "\\x", "%c0%ae", "%e0%80", "%u", "%", "a/*", "\uff0e",
    # sqli, nosql, ldap
    "'", "' ", "or ", "or 1", "or 'a'", "or a=a ", "|| '", "union(", "union select a", "; insert into ", "; update a ",
    "(select a ", "select ", "chr(1)", "cast(", "1 order by 1,", "group by a ", "' --", "[$", ",$in", "*)(", "(|(a", ")(",
    # xss, xxe
    "<", "<a ", "<script ", "' a=b ", " onerror=a", "java script:", "data:text/html", "style=", "';", "<!doctype a ", "<!entity",
    # cmdi, crlf
    ";", ";cat ", "; echo ", "|id", "`", "=`id ", "(`echo ", "$(echo ", "$((1", "() {", "\n", "\r\n", "a\n",
    # traversal, ssti, ssrf, jndi
    ".", "..", "../", ".../.", "/", "\\", "0x2f", "/etc/", "=/etc/a", "file:/", "{{a", "{{1", "@(", "<%=", "#{1", "://a.", "://127.", "${env:a",
])
def test_hostile_input_cannot_stall_the_scanner(unit):
    start = time.perf_counter()
    scan_payload(unit * (100_000 // len(unit)))
    assert time.perf_counter() - start < 2


def test_common_log_format_is_not_a_missing_user_agent():
    assert from_log('"GET / HTTP/1.1" 200 12') == set()


def test_dash_is_a_missing_user_agent():
    assert "bare_or_missing_ua" in from_log('"GET / HTTP/1.1" 200 12 "-" "-"')


def test_payload_in_user_agent_and_referer():
    assert "jndi_lookup" in from_log('"GET / HTTP/1.1" 200 1 "-" "${jndi:ldap://x/a}"')
    assert "script_tag" in from_log('"GET / HTTP/1.1" 200 1 "http://x/?<script>" "Moz X"')


def test_lines_that_used_to_be_dropped():
    assert "union_select" in from_log('"GET /?id=1 UNION SELECT 1 HTTP/1.1" 200 1 "-" "Moz X"')
    assert "automation_ua:sqlmap" in from_log(r'"GET / HTTP/1.1" 200 1 "-" "a\" sqlmap/1"')
    assert from_log(r'"\x16\x03\x01\x00" 400 0 "-" "Moz X"') == {"malformed_request"}


def test_unparsed_lines_are_counted():
    a = LogAnalyzer()
    a.feed_lines(["nonsense", "", PREFIX + '"GET / HTTP/1.1" 200 1'])
    assert (a.parsed_lines, a.unparsed_lines) == (1, 1)


def test_summary_can_be_called_twice():
    a = LogAnalyzer(enum_distinct_paths=2)
    a.feed_lines([PREFIX + f'"GET /{i} HTTP/1.1" 200 1 "-" "Moz X"' for i in range(3)])
    assert len(a.summary()) == len(a.summary()) == 1


def test_sentry_port_zero_and_event_cap():
    sentry = NetSentry([0], bind_host="127.0.0.1", max_events=2)
    try:
        assert sentry.start()[0] > 0
    finally:
        sentry.stop()
    for i in range(5):
        sentry._record(1, ("192.0.2.1", i), False)
    assert len(sentry.events) == 2 and sentry.offenders() == {"192.0.2.1": 5}


def test_options_work_on_both_sides_of_the_command(capsys):
    assert main(["scan", "GET", "/?q=<script>", "--json"]) == 1
    after = json.loads(capsys.readouterr().out)
    assert main(["--json", "scan", "GET", "/?q=<script>"]) == 1
    assert json.loads(capsys.readouterr().out) == after
    assert main(["scan", "GET", "/?q=<script>", "--min-severity", "CRITICAL"]) == 0


def test_missing_log_is_an_error_not_a_finding(capsys):
    assert main(["logs", "/no/such/file"]) == 2
    assert "error" in capsys.readouterr().err
