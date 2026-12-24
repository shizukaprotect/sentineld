from datetime import datetime, timezone, timedelta

from sentineld.log_analyzer import LogAnalyzer, parse_line, LogEvent
from sentineld.signatures import Severity


# Real access logs URL-encode spaces in the request line, so the path is a single
# whitespace-free token. We use the encoded form here.
SAMPLE = (
    '203.0.113.9 - - [24/Dec/2026:10:00:01 +0300] "GET /?id=1%20OR%201=1-- HTTP/1.1" 200 12 "-" "sqlmap/1.7"'
)


def test_parse_combined_line():
    ev = parse_line(SAMPLE)
    assert ev is not None
    assert ev.ip == "203.0.113.9"
    assert ev.method == "GET"
    assert ev.status == 200
    assert "sqlmap" in ev.ua.lower()
    assert ev.time is not None


def test_parse_garbage_returns_none():
    assert parse_line("this is not a log line") is None


def test_scanner_ua_and_payload_detected():
    a = LogAnalyzer()
    a.feed_lines([SAMPLE])
    techs = {f.technique for f in a.summary()}
    assert any(t.startswith("automation_ua") for t in techs)
    assert "boolean_tautology" in techs


def test_burst_detection():
    a = LogAnalyzer(burst_window_seconds=60, burst_threshold=10)
    base = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
    found_burst = False
    for i in range(15):
        ev = LogEvent(ip="198.51.100.5", time=base + timedelta(seconds=i),
                      method="GET", path=f"/p{i}", status=404, size=0, ua="python-requests/2.31")
        for f in a.feed_event(ev):
            if f.technique == "request_burst":
                found_burst = True
    assert found_burst


def test_enumeration_and_404_aggregate():
    a = LogAnalyzer(enum_distinct_paths=5, enum_404_threshold=5)
    base = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
    for i in range(8):
        a.feed_event(LogEvent(ip="198.51.100.7", time=base + timedelta(seconds=i * 10),
                              method="GET", path=f"/admin{i}", status=404, size=0, ua="curl/8"))
    techs = {f.technique for f in a.summary()}
    assert "path_enumeration" in techs
    assert "fuzzing_404s" in techs


def test_top_offenders():
    a = LogAnalyzer()
    for _ in range(3):
        a.feed_event(LogEvent(ip="1.2.3.4", time=None, method="GET",
                              path="/?q=1 UNION SELECT 1", status=200, size=0, ua="x"))
    a.summary()
    assert a.top_offenders()[0][0] == "1.2.3.4"
