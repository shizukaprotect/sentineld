import io
import json

import pytest

from sentineld import LogAnalyzer
from sentineld.cli import main
from sentineld.live import LiveAnalyzer
from sentineld.sigma import SigmaError, compile_rule, load_rules
from sentineld.yaml_lite import YamlError, load_all

LINE = '192.0.2.{ip} - - [24/Dec/2026:10:00:01 +0300] "GET {path} HTTP/1.1" {status} 512 "-" "{ua}"'


def line(path="/", status=200, ua="Mozilla/5.0 (X11) Firefox/140", ip=1):
    return LINE.format(ip=ip, path=path, status=status, ua=ua)


def rule(detection, **extra):
    return compile_rule({"title": "T", "logsource": {"category": "webserver"}, "detection": detection, **extra})


def hit(detection, **request):
    analyzer = LogAnalyzer(rules=[rule(detection)])
    return any(f.category == "sigma" for f in analyzer.feed_lines([line(**request)]))


RULE = """\
title: Shop Backup Download    # a comment
level: high
logsource:
    category: webserver
detection:
    selection:
        cs-uri-stem|endswith:
            - '.bak'
            - ".old"
        sc-status: 200
    filter_main_office:
        c-ip|cidr: 192.0.2.128/25
    condition: selection and not 1 of filter_main_*
"""


@pytest.mark.parametrize("detection, request_, expected", [
    ({"s": {"cs-uri-query|contains": "ID=1"}, "condition": "s"}, {"path": "/?id=12"}, True),
    ({"s": {"cs-uri-query|contains|cased": "ID=1"}, "condition": "s"}, {"path": "/?id=12"}, False),
    ({"s": {"cs-uri-query|contains|all": ["a=", "b="]}, "condition": "s"}, {"path": "/?a=1"}, False),
    ({"s": {"cs-uri": "/a*c?e"}, "condition": "s"}, {"path": "/abbbcde"}, True),
    ({"s": {"cs-uri": "/a*c?e"}, "condition": "s"}, {"path": "/abbbcdef"}, False),
    ({"s": {"cs-uri|endswith": r"\*"}, "condition": "s"}, {"path": "/a*"}, True),
    ({"s": {"cs-uri|endswith": r"\*"}, "condition": "s"}, {"path": "/ab"}, False),
    ({"s": {"cs-uri|re": r"^/\d{3}$"}, "condition": "s"}, {"path": "/123"}, True),
    ({"s": {"sc-status|gte": 500}, "condition": "s"}, {"status": 503}, True),
    ({"s": {"sc-status|gte": 500}, "condition": "s"}, {"status": 404}, False),
    ({"s": {"c-uri-extension": "php"}, "condition": "s"}, {"path": "/a.b/x.PHP?y=1.txt"}, True),
    ({"s": {"cs-user-agent": None}, "condition": "s"}, {"ua": "-"}, True),
    ({"s": [{"cs-uri": "/a"}, {"cs-uri": "/b"}], "condition": "s"}, {"path": "/b"}, True),
    ({"words": ["one", "Fire*140"], "condition": "words"}, {}, True),
    ({"words": {"|cased": "firefox"}, "condition": "words"}, {}, False),
    ({"a": {"cs-uri": "/x"}, "b": {"sc-status": 200}, "condition": "not a and (b or a)"}, {"path": "/y"}, True),
    ({"a1": {"cs-uri": "/x"}, "a2": {"sc-status": 200}, "condition": "all of a*"}, {"path": "/y"}, False),
    ({"a1": {"cs-uri": "/x"}, "a2": {"sc-status": 200}, "condition": "1 of them"}, {"path": "/y"}, True),
])
def test_matching(detection, request_, expected):
    assert hit(detection, **request_) is expected


@pytest.mark.parametrize("detection", [
    {"s": {"cs-host": "a"}, "condition": "s"},              # not in an access log
    {"s": {"cs-uri|base64": "a"}, "condition": "s"},
    {"s": {"cs-uri|re": "("}, "condition": "s"},
    {"s": {"cs-uri": "a"}, "condition": "s | count() > 5"},
    {"s": {"cs-uri": "a"}, "condition": "s and other"},
    {"s": {"cs-uri": "a"}, "condition": "(s"},
    {"s": {"cs-uri": "a"}, "condition": "1 of x*"},
    {"s": {}, "condition": "s"},
    {"s": {"|cidr": "192.0.2.0/24"}, "condition": "s"},
    {"s": {"cs-uri": "a"}},
])
def test_a_rule_that_cannot_be_applied_is_refused(detection):
    with pytest.raises(SigmaError):
        rule(detection)


def test_rules_for_other_logs_are_refused():
    with pytest.raises(SigmaError):
        compile_rule({"logsource": {"category": "proxy"}, "detection": {"s": ["a"], "condition": "s"}})


def test_files_and_reasons(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub/good.yml").write_text(RULE, encoding="utf-8")
    (tmp_path / "bad.yml").write_text("a: &x 1\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    rules, skipped = load_rules([str(tmp_path)])
    assert [(r.title, r.technique, r.severity.name) for r in rules] == [("Shop Backup Download", "shop_backup_download", "HIGH")]
    assert len(skipped) == 1 and "bad.yml" in skipped[0]
    with pytest.raises(OSError):
        load_rules([str(tmp_path / "missing.yml")])


def test_one_bad_document_does_not_hide_the_others(tmp_path):
    path = tmp_path / "many.yml"
    path.write_text("---\n".join([RULE, "title: no detection\n", RULE]), encoding="utf-8")
    rules, skipped = load_rules([str(path)])
    assert len(rules) == 2
    assert len(skipped) == 1 and "document 2" in skipped[0]


def test_follow(tmp_path, capsys, monkeypatch):
    rules = tmp_path / "r.yml"
    rules.write_text(RULE, encoding="utf-8")
    monkeypatch.setattr("sys.stdin", io.StringIO(line("/site.old") + "\n"))
    assert main(["logs", "-", "--follow", "--json", "--sigma", str(rules)]) == 1
    assert "shop_backup_download" in capsys.readouterr().out


def test_command_line_and_live(tmp_path, capsys):
    rules, log = tmp_path / "r.yml", tmp_path / "a.log"
    rules.write_text(RULE, encoding="utf-8")
    log.write_text("\n".join([line("/site.old"), line("/site.old", ip=200), line("/site.old", status=404, ip=2)]), encoding="utf-8")
    assert main(["logs", str(log), "--sigma", str(rules), "--json"]) == 1
    findings = [f for f in json.loads(capsys.readouterr().out) if f["category"] == "sigma"]
    assert [(f["where"], f["severity"]) for f in findings] == [("192.0.2.1", "HIGH")]

    live = LiveAnalyzer(rules=load_rules([str(rules)])[0])
    assert "sigma" in {a["category"] for a in live.feed(line("/site.old"))}


def test_no_usable_rule_is_an_error(tmp_path, capsys):
    (tmp_path / "r.yml").write_text("title: x\n", encoding="utf-8")
    (tmp_path / "a.log").write_text(line(), encoding="utf-8")
    assert main(["logs", str(tmp_path / "a.log"), "--sigma", str(tmp_path / "r.yml")]) == 2
    assert "skipped" in capsys.readouterr().err


@pytest.mark.parametrize("text, expected", [
    ("a: 1\nb: 'it''s # here' # not here", {"a": 1, "b": "it's # here"}),
    ("a:\n- x\n- y: 1\n  z: null", {"a": ["x", {"y": 1, "z": None}]}),
    ('a: [1, "b, c", {d: e}]', {"a": [1, "b, c", {"d": "e"}]}),
    ("a: |\n  one\n    two\n\nb: >-\n  x\n  y", {"a": "one\n  two\n", "b": "x y"}),
    ("a: one\n  two\nb: \"x\\ty\"", {"a": "one two", "b": "x\ty"}),
    ("a: http://b/c#d", {"a": "http://b/c#d"}),
    ("a: 007", {"a": "007"}),
])
def test_yaml(text, expected):
    assert load_all(text) == [expected]


def test_yaml_documents():
    assert load_all("---\na: 1\n---\n# nothing\n---\nb: 2\n") == [{"a": 1}, {"b": 2}]


@pytest.mark.parametrize("text", ["a: &x 1", "a: *x", "a: !!python/object:os.system x", "a: 1\na: 2", "a: 'x", "a: [1", "\ta: 1", "a: 1\nb", "--- a: 1", "a: {[b]: c}",
                                  "a: " + "[" * 5000])
def test_yaml_that_is_refused(text):
    with pytest.raises(YamlError):
        load_all(text)
