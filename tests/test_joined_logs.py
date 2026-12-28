"""Joined logs jump back in time. What is hours or days apart must not add up."""
from datetime import datetime, timedelta, timezone

from sentineld import LogAnalyzer, LogEvent

START = datetime(2026, 12, 1, tzinfo=timezone.utc)


def request(hours, path="/", ip="192.0.2.1", method="GET", status=200):
    return LogEvent(ip, START + timedelta(hours=hours), method, path, status, 0, ua="Moz X")


def refused(hours, ip="192.0.2.1"):
    return request(hours, "/login", ip, "POST", 401)


def techniques(events):
    analyzer = LogAnalyzer()
    for ev in events:
        analyzer.feed_event(ev)
    return [f.technique for f in analyzer.findings]


def test_two_logs_of_one_day_are_no_burst():
    assert techniques([request(i / 6) for _ in range(2) for i in range(140)]) == []


def test_a_burst_is_still_found_after_the_jump_and_out_of_order():
    second = 1 / 3600
    assert techniques([request(20), *(request(i * second / 2) for i in range(100))]) == ["request_burst"]
    swapped = [request((i ^ 1) * second / 2) for i in range(100)]
    assert techniques(swapped) == ["request_burst"]


def test_refused_logins_hours_apart_do_not_add_up():
    assert techniques([refused(4 * i) for _ in range(4) for i in range(6)]) == []
    assert techniques([refused(24 * day + i / 4) for day in (3, 2, 1, 0) for i in range(6)]) == []


def test_refused_addresses_of_different_days_do_not_add_up():
    assert techniques([refused(24 * day + i, f"192.0.{day}.{i}") for day in (3, 2, 1, 0) for i in range(6)]) == []


def test_guessing_is_still_found_after_the_jump():
    assert techniques([refused(48), *(refused(i / 4) for i in range(20))]) == ["password_guessing"]
    many = [refused(48, "192.0.3.1"), *(refused(i / 4, f"192.0.2.{i}") for i in range(20))]
    assert techniques(many) == ["credential_spray"]
