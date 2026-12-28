import json
import time

import pytest

from sentineld import IgnoreList, LogAnalyzer, Severity, ml, scan_payload, scan_request, score_findings
from sentineld.cli import main
from sentineld.live import LiveAnalyzer

NAME = "model/attack_like_value"
LINE = '192.0.2.7 - - [24/Dec/2026:10:00:01 +0300] "GET {} HTTP/1.1" 200 5 "-" "Moz X"'


def names(findings):
    return [f"{f.category}/{f.technique}" for f in findings]


@pytest.fixture
def eager(monkeypatch):
    """A model that objects to everything it is asked about, whatever the signatures know by now."""
    model = ml.load()._replace(threshold=-1000.0)
    monkeypatch.setattr(ml, "load", lambda: model)


@pytest.mark.parametrize("value, expected", [
    ("zq') || (7) like (7) -- k", 1.280),
    ('%3Cxml id=k%3E%3C![CDATA[%3Cq onq=zed()%3E]]%3E', 4.698),
    ('"))) or 9 like 9 /*', 6.082),
    ('Fatma Nur\'un yeni "mavi" defteri (2. baskı)', -6.442),
    ('{"city": "İzmir", "rooms": [2, 3]}', -5.457),
    ('https://shop.example/a?b=1&c=%C3%A7ay', -5.979),
])
def test_shipped_model_gives_fixed_scores(value, expected):
    assert ml.score(value) == pytest.approx(expected, abs=0.01)
    assert [f.severity for f in ml.judge(value, "q")] == [Severity.MEDIUM] * (expected >= ml.load().threshold)


@pytest.mark.parametrize("value", ["", "a & b", "it's", "plain words, and more: 12.50", "2026-12-24", "name@example.com"])
def test_values_that_cannot_be_an_attack_are_not_judged(value):
    assert ml.score(value) is None and ml.judge(value) == []


def test_finding_says_that_a_model_decided(eager):
    finding = ml.judge("(some) value", "query")[0]
    assert (finding.category, finding.technique, finding.where) == ("model", "attack_like_value", "query")
    assert finding.severity == Severity.MEDIUM and "model" in finding.description
    assert not score_findings([finding]).reached        # one opinion of a model is not a verdict


def test_off_unless_asked(eager):
    assert NAME not in names(scan_payload("(some) value")) + names(scan_request("GET", "/?q=(some)+value"))
    assert names(scan_payload("(some) value", ml=True)) == [NAME]


def test_not_asked_where_a_signature_decided(eager):
    assert NAME not in names(scan_request("GET", "/?q=<script>alert(1)</script>", ml=True))
    assert NAME in names(scan_request("GET", "/?q=<script>alert(1)</script>&p=(some)+value", ml=True))


@pytest.mark.parametrize("path, body, asked", [
    ("/?q=(some)+value", None, True),
    ("/(some)/value", None, False),
    ("/", "a=1&q=(some)+value", True),
    ("/", '{"a": ["(some) value"]}', True),
    ("/", "(some) value", False),
])
def test_which_values_are_judged(eager, path, body, asked):
    assert (NAME in names(scan_request("POST", path, {"Referer": "(some) value"}, body, ml=True))) == asked


def test_ignore_list(eager):
    target = "/?q=(some)+value"
    for entry, extra, left in [(NAME, "", 0), (f"{NAME} param=q", "", 0), (f"{NAME} param=q", "&p=(other)+value", 1),
                               (f"{NAME} path=/x", "", 1)]:
        ignore = IgnoreList([entry])
        assert len(scan_request("GET", target + extra, ignore=ignore, ml=True)) == left
        assert sum(ignore.counts.values()) == 1 - left


def test_logs(eager):
    line = LINE.format("/?q=(some)+value")
    assert LogAnalyzer().feed_lines([line]) == []
    assert names(LogAnalyzer(ml=True).feed_lines([line])) == [NAME]
    assert [a["technique"] for a in LiveAnalyzer(ml=True).feed(line)] == ["attack_like_value"]


def test_command_line(eager, capsys, tmp_path):
    log = tmp_path / "access.log"
    log.write_text(LINE.format("/?q=(some)+value") + "\n", encoding="utf-8")
    for command in (["scan", "GET", "/?q=(some)+value"], ["logs", str(log)]):
        assert main([*command, "--json"]) == 0
        capsys.readouterr()
        assert main([*command, "--json", "--ml"]) == 1
        assert [f["technique"] for f in json.loads(capsys.readouterr().out)] == ["attack_like_value"]


def test_long_values_take_no_longer():
    start = time.perf_counter()
    for piece in ("'(or", "%2527", "&#x27;", "\u015f'"):
        ml.score(piece * 500_000)
    assert time.perf_counter() - start < 2


def test_model_for_other_features_is_refused(tmp_path):
    data = json.loads(ml._SHIPPED.read_text(encoding="utf-8"))
    path = tmp_path / "model.json"
    path.write_text(json.dumps({**data, "features": "other"}), encoding="utf-8")
    with pytest.raises(ValueError, match="other features"):
        ml.load.__wrapped__(path)
