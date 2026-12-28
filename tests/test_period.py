"""--since and --until: what lies in the period, in which time zone."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from sentineld import LogAnalyzer
from sentineld.cli import main
from sentineld.period import Period, read_when

NOW = datetime(2026, 12, 24, 12, tzinfo=timezone.utc)


def line(time, path="/", ip="192.0.2.1"):
    return f'{ip} - - [{time}] "GET {path} HTTP/1.1" 200 5 "-" "Moz X"'


def kept(lines, since=None, until=None):
    seen, period = [], Period(since and read_when(since, now=NOW), until and read_when(until, True, NOW))
    analyzer = LogAnalyzer(period=period)
    for text in lines:
        before = period.outside
        analyzer.feed_lines([text])
        if period.outside == before:
            seen.append(text)
    return [lines.index(text) for text in seen]


DAYS = [line(f"{day}/Dec/2026:{time} +0300") for day, time in
        ((1, "23:59:59"), (2, "00:00:00"), (2, "14:30:20"), (2, "23:59:59"), (3, "00:00:00")) for day in [f"{day:02d}"]]


@pytest.mark.parametrize("since, until, expected", [
    ("2026-12-02", None, [1, 2, 3, 4]), (None, "2026-12-02", [0, 1, 2, 3]), ("2026-12-02", "2026-12-02", [1, 2, 3]),
    ("2026-12-02 14:30", "2026-12-02T14:30", [2]), ("2026-12-02T14:30:21", None, [3, 4]), (None, "2026-12-02T14:30:20", [0, 1, 2]),
    # The same moment with an offset: 14:30 +03:00 is 11:30 UTC.
    ("2026-12-02T11:30:20Z", "2026-12-02T11:30:20+00:00", [2]), ("2026-12-02T14:30Z", None, [3, 4]),
    ("2026-12-02T14:30+03:00", "2026-12-02T14:31+0300", [2]), ("02/Dec/2026:14:30:20 +0300", None, [2, 3, 4]),
    ("3w", None, []), ("30d", None, [0, 1, 2, 3, 4]),
])
def test_bounds(since, until, expected):
    assert kept(DAYS, since, until) == expected


def test_a_time_without_a_zone_follows_the_log():
    iis = ["#Fields: date time c-ip cs-method cs-uri-stem sc-status",
           "2026-12-02 09:00:00 192.0.2.1 GET / 200", "2026-12-02 11:00:00 192.0.2.1 GET / 200"]     # always UTC
    assert kept(iis, "2026-12-02T10:00") == [0, 2]
    assert kept(iis, "2026-12-02T13:00+03:00") == [0, 2]
    assert kept(iis, "2026-12-02T15:00+03:00") == [0]


def test_ages_count_from_now():
    assert read_when("90m", now=NOW) == NOW - timedelta(minutes=90)
    assert read_when("2w", now=NOW) == NOW - timedelta(days=14)


@pytest.mark.parametrize("text", ["", "yesterday", "24", "24x", "-1h", "2026-13-01", "2026-12-32", "2026-12-01T25:00", "1700000000",
                                  "999999w", "٢٤h", "2026-12-01T14", "2026-12-01T14:30+99:00", "nan", "inf"])
def test_what_is_no_time_is_refused(text):
    with pytest.raises(ValueError):
        read_when(text, now=NOW)


def test_what_is_outside_does_not_add_up():
    failed = [f'192.0.2.1 - - [24/Dec/2026:{10 + i // 60}:{i % 60:02d}:00 +0300] "POST /login HTTP/1.1" 401 5 "-" "Moz X"'
              for i in range(30)]
    whole, part = LogAnalyzer(), LogAnalyzer(period=Period(read_when("2026-12-24T10:15")))
    whole.feed_lines(failed)
    part.feed_lines(failed)
    assert [f.technique for f in whole.summary()] == ["password_guessing"] and part.summary() == []


def test_command_line(tmp_path, capsys):
    log = tmp_path / "a.log"
    attack = "/?id=1'+union+select+1,2--"
    log.write_text("\n".join([line("01/Dec/2026:10:00:00 +0300", attack), line("02/Dec/2026:10:00:00 +0300"), line("no time", attack)]))
    assert main(["logs", str(log), "--since", "2026-12-01", "--until", "2026-12-01", "--json"]) == 1
    out = capsys.readouterr()
    assert json.loads(out.out) and "1 of 3 request(s) are in the period" in out.err and "1 request(s) have no time" in out.err
    assert main(["logs", str(log), "--since", "2026-12-02"]) == 0
    assert main(["logs", str(log), "--since", "2026-12-03", "--until", "2026-12-02"]) == 2
    assert "ends before it starts" in capsys.readouterr().err
    assert main(["logs", str(log), "--since", "soon"]) == 2
    assert main(["logs", str(log), "--since", ""]) == 2
    assert main(["logs", str(log), "--since", "1h", "--follow"]) == 2
