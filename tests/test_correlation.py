import io
import json

import pytest

from sentineld import LogAnalyzer
from sentineld.cli import main
from sentineld.correlation import CorrelationWatch, compile_correlation
from sentineld.live import LiveAnalyzer
from sentineld.sigma import SigmaError, compile_rule, load_rules

LINE = '{ip} - - [24/Dec/2026:{time} +0300] "GET {path} HTTP/1.1" {status} 512 "-" "{ua}"'


def line(second=0, path="/", ip="192.0.2.1", status=200, ua="Moz X"):
    time = f"{10 + second // 3600:02}:{second // 60 % 60:02}:{second % 60:02}"
    return LINE.format(ip=ip, time=time, path=path, status=status, ua=ua)


def base(name, detection, **extra):
    return compile_rule({"title": name, "name": name, "logsource": {"category": "webserver"},
                         "detection": {"s": detection, "condition": "s"}, **extra})


MISSING = base("missing", {"sc-status": 404}, id="0b1c")
ADMIN = base("admin", {"cs-uri-stem|startswith": "/admin"})


def correlation(kind="event_count", rules="missing", document=None, **body):
    body = {"type": kind, "rules": rules, "timespan": "1m", **body}
    return compile_correlation({"title": "C", "correlation": body, **(document or {})}, [MISSING, ADMIN])


def fired(rule, lines, **options):
    analyzer = LogAnalyzer(rules=[rule], **options)
    return [f for f in analyzer.feed_lines(lines) if f.category == "sigma"]


THREE = {"condition": {"gte": 3}, "group-by": ["c-ip"]}


def test_event_count():
    found = fired(correlation(**THREE), [line(i, status=404) for i in range(9)])
    assert len(found) == 1                                   # once, not for every request after it
    assert found[0].where == "192.0.2.1" and "3 matching requests within 1 m; c-ip=192.0.2.1" in found[0].description


@pytest.mark.parametrize("lines, expected", [
    ([line(0, status=404), line(1, status=404), line(2)], 0),                                       # one does not match
    ([line(i * 40, status=404) for i in range(5)], 0),                                              # too slow
    ([line(i, status=404, ip=f"192.0.2.{i}") for i in range(5)], 0),                                # different groups
    ([line(i, status=404) for i in (0, 60)] + [line(30, status=404)], 1),                           # out of order
    ([line(i, status=404) for i in (3600, 3601, 0)], 0),                                            # an older log follows
    ([line(i, status=404) for i in (0, 1, 2, 500, 501, 502)], 2),                                   # again later
])
def test_window(lines, expected):
    assert len(fired(correlation(**THREE), lines)) == expected


def test_gt_and_no_group():
    rule = correlation(rules=["0b1c", "admin"], condition={"gt": 2})
    lines = [line(i, "/admin", ip=f"192.0.2.{i}", status=404) for i in range(3)]
    assert fired(rule, lines[:2]) == []                      # matching two rules is still one request
    found, = fired(rule, lines)
    assert found.where == "aggregate" and found.tags == []
    assert [a["ip"] for x in [LiveAnalyzer(rules=[rule])] for y in lines for a in x.feed(y) if a["category"] == "sigma"] == ["-"]


def test_value_count():
    rule = correlation("value_count", condition={"field": "cs-uri-stem", "gte": 3}, **{"group-by": "c-ip"})
    assert fired(rule, [line(i, "/a", status=404) for i in range(9)]) == []
    assert len(fired(rule, [line(i, f"/a{i % 3}?n={i}", status=404) for i in range(9)])) == 1
    agent = correlation("value_count", condition={"field": "cs-user-agent", "gte": 2})
    assert fired(agent, [line(0, status=404), line(1, status=404, ua="-")]) == []       # "-" is no value


def test_temporal():
    rule = correlation("temporal", ["missing", "admin"], **{"group-by": ["c-ip"]})
    assert len(fired(rule, [line(0, "/admin"), line(5, status=404)])) == 1
    assert len(fired(rule, [line(0, status=404), line(5, "/admin")])) == 1
    assert fired(rule, [line(0, "/admin"), line(90, status=404)]) == []
    assert fired(rule, [line(0, "/admin"), line(5, status=404, ip="192.0.2.2")]) == []


@pytest.mark.parametrize("body", [
    {"kind": "temporal_ordered"}, {"kind": "value_sum"}, {"kind": None}, {"rules": "nobody"}, {"rules": []}, {"rules": None},
    {"timespan": "1w"}, {"timespan": "0m"}, {"timespan": 5}, {"timespan": None}, {"group-by": ["cs-host"]}, {"group-by": []},
    {"condition": None}, {"condition": {"lt": 3}}, {"condition": {"gte": 3, "lte": 9}}, {"condition": {"gte": 0}},
    {"condition": {"gte": True}}, {"condition": {"gte": "3"}}, {"condition": {"gte": 10**9}}, {"condition": {"eq": 3}},
    {"aliases": {"ip": {"missing": "c-ip"}}}, {"generate": "yes"},
    {"kind": "value_count"}, {"kind": "value_count", "condition": {"field": "cs-host", "gte": 2}},
    {"kind": "value_count", "condition": {"field": ["c-ip"], "gte": 2}},
    {"kind": "temporal", "condition": {"gte": 2}}, {"document": {"detection": {"s": "a", "condition": "s"}}},
])
def test_what_is_not_supported_is_refused(body):
    with pytest.raises(SigmaError):
        correlation(**{"condition": {"gte": 3}, **body})


def test_an_ambiguous_name_is_refused():
    with pytest.raises(SigmaError, match="2 rules"):
        compile_correlation({"correlation": {"type": "temporal", "rules": "missing", "timespan": "1m"}},
                            [MISSING, base("missing", {"sc-status": 500})])


RULES = """\
title: Slow Sweep
correlation:
    type: event_count
    rules:
        - page_missing
    group-by:
        - c-ip
    timespan: 5m
    condition:
        gte: 3
level: high
---
title: Page Missing
name: page_missing
level: low
logsource:
    category: webserver
detection:
    selection:
        sc-status: 404
    condition: selection
"""


def test_files(tmp_path, capsys, monkeypatch):
    rules, log = tmp_path / "r.yml", tmp_path / "a.log"
    rules.write_text(RULES, encoding="utf-8")
    log.write_text("\n".join(line(i * 60, status=404) for i in range(4)), encoding="utf-8")
    assert main(["logs", str(log), "--sigma", str(rules), "--json"]) == 1
    found, = json.loads(capsys.readouterr().out)
    assert (found["technique"], found["severity"], found["evidence"]) == ("slow_sweep", "HIGH", "c-ip=192.0.2.1")
    # The rule it counts reports on its own only when asked to.
    rules.write_text(RULES.replace("timespan: 5m", "timespan: 5m\n    generate: true"), encoding="utf-8")
    monkeypatch.setattr("sys.stdin", io.StringIO(log.read_text(encoding="utf-8")))
    assert main(["logs", "-", "--follow", "--sigma", str(rules), "--json"]) == 1
    assert {json.loads(x)["technique"] for x in capsys.readouterr().out.splitlines()} == {"slow_sweep", "page_missing"}
    # Its entry in an exception list cannot name a path, since it is about many requests.
    options = ["logs", str(log), "--sigma", str(rules), "--min-severity", "HIGH", "--ignore"]
    assert main([*options, "sigma/slow_sweep"]) == 0
    assert main([*options, "sigma/slow_sweep path=/"]) == 2


def test_a_refused_correlation_leaves_its_rule_loud(tmp_path):
    (tmp_path / "r.yml").write_text(RULES.replace("event_count", "temporal_ordered"), encoding="utf-8")
    rules, skipped = load_rules([str(tmp_path)])
    assert [(r.title, r.alert) for r in rules] == [("Page Missing", True)]
    assert len(skipped) == 1 and "temporal_ordered is not supported" in skipped[0] and "document 1" in skipped[0]


def test_a_correlation_of_correlations_is_refused(tmp_path):
    more = "---\ntitle: Twice\ncorrelation:\n  type: temporal\n  rules: slow\n  timespan: 1h\n"
    (tmp_path / "r.yml").write_text(RULES.replace("title: Slow Sweep", "title: Slow Sweep\nname: slow") + more, encoding="utf-8")
    rules, skipped = load_rules([str(tmp_path)])
    assert len(rules) == 2 and len(skipped) == 1 and "'slow'" in skipped[0]


def watch(rule, lines, **limits):
    analyzer, w = LogAnalyzer(), CorrelationWatch([rule], **limits)
    hits = [h for x in lines for h in w.feed(analyzer.parse(x), {MISSING})]
    return w, hits


def test_memory_is_bounded_and_losses_are_counted():
    crowd = [line(i // 100, status=404, ip=f"198.51.{i // 250}.{i % 250}") for i in range(1000)]
    w, _ = watch(correlation(**THREE), crowd, max_groups=50)
    assert len(w._counters[0]._groups) == 50 and w.dropped == 950
    many = correlation(condition={"gte": 40}, **{"group-by": ["c-ip"]})
    w, _ = watch(many, [line(0, status=404, ip=f"192.0.2.{i % 20}") for i in range(600)], max_stored=100)
    assert sum(len(g.marks) for g in w._counters[0]._groups.values()) == w._counters[0]._stored <= 100 and w.dropped
    # Groups whose time is over go without being counted as a loss.
    w, _ = watch(correlation(**THREE), [line(i * 70, status=404, ip=f"192.0.2.{i}") for i in range(100)])
    assert len(w._counters[0]._groups) == 1 and w.dropped == 0


def test_requests_without_a_time_are_mentioned(tmp_path, capsys):
    (tmp_path / "r.yml").write_text(RULES, encoding="utf-8")
    log = tmp_path / "a.log"
    log.write_text((line(status=404).replace("24/Dec/2026", "no/time") + "\n") * 5, encoding="utf-8")
    assert main(["logs", str(log), "--sigma", str(tmp_path / "r.yml")]) == 0
    assert "5 matching request(s) have no time" in capsys.readouterr().err
