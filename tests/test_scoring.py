import io
import json

import pytest

from sentineld import Finding, LogAnalyzer, Severity, scan_request, score_findings
from sentineld.cli import main
from sentineld.live import LiveAnalyzer

LOW3 = "/?a=see+../../x&b={{name}}&c=<script>"                 # three weak signs of three kinds
LINE = '192.0.2.1 - - [24/Dec/2026:10:00:01 +0300] "GET {} HTTP/1.1" 200 5 "-" "{}"'


def finding(severity, technique="t", category="sqli"):
    return Finding(category, technique, severity, "")


def test_weak_signs_add_up():
    found = scan_request("GET", LOW3)
    assert {f.severity for f in found} == {Severity.LOW}
    score = score_findings(found)
    assert score.reached and score.points == 6
    assert set(score.counted) == {"xss/script_tag", "traversal/dot_dot_slash", "ssti/template_expr"}


def test_a_technique_counts_once_at_its_highest():
    score = score_findings([finding(Severity.LOW), finding(Severity.MEDIUM), finding(Severity.LOW)])
    assert score.counted == {"sqli/t": 4} and not score.reached


@pytest.mark.parametrize("found, reached", [
    ([], False), ([Severity.LOW], False), ([Severity.LOW] * 2, False), ([Severity.MEDIUM], False),
    ([Severity.LOW] * 3, True), ([Severity.MEDIUM, Severity.LOW], True), ([Severity.HIGH], True)])
def test_default_threshold(found, reached):
    assert score_findings([finding(s, str(i)) for i, s in enumerate(found)]).reached is reached


def test_sensitivity():
    found = [finding(Severity.MEDIUM), finding(Severity.LOW, "u"), finding(Severity.LOW, "v", "evasion"),
             finding(Severity.LOW, "w", "recon"), finding(Severity.INFO, "x")]
    assert [score_findings(found, sensitivity=s).points for s in (1, 2, 3)] == [4, 6, 10]


@pytest.mark.parametrize("settings", [{"threshold": 0}, {"sensitivity": 0}, {"sensitivity": 4}])
def test_wrong_settings(settings):
    with pytest.raises(ValueError):
        score_findings([], **settings)


def test_scan_command(capsys):
    assert main(["scan", "GET", LOW3, "--min-severity", "MEDIUM"]) == 0
    assert capsys.readouterr().out == "No findings.\n"
    assert main(["scan", "GET", LOW3, "--min-severity", "MEDIUM", "--score"]) == 1
    assert "Score 6, threshold 6: suspicious" in capsys.readouterr().out
    assert main(["scan", "GET", LOW3, "--score-threshold", "7", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert (out["score"], out["suspicious"], len(out["findings"])) == (6, False, 3)
    assert main(["scan", "GET", LOW3, "--sensitivity", "1"]) == 0
    assert main(["scan", "GET", LOW3, "--score-threshold", "0"]) == 2


def test_logs():
    line = LINE.format(LOW3, "Moz X")
    plain = LogAnalyzer()
    plain.feed_lines([line])
    assert "score" not in {f.category for f in plain.summary()}
    scored = LogAnalyzer(score_threshold=6)
    scored.feed_lines([line, LINE.format("/?a=<script>", "Moz X")])
    top = scored.summary()[0]
    assert (top.technique, top.severity) == ("request_score", Severity.HIGH) and "script_tag" in top.description
    assert [f.category for f in scored.summary()].count("score") == 1
    # The client's name counts at the strictest level only.
    for sensitivity, expected in ((2, False), (3, True)):
        a = LogAnalyzer(score_threshold=6, sensitivity=sensitivity)
        a.feed_lines([LINE.format("/?b=see+../../x&a=<script>", "curl/8")])
        assert ("score" in {f.category for f in a.summary()}) is expected


def test_live_and_command_line(tmp_path, capsys, monkeypatch):
    line = LINE.format(LOW3, "Moz X")
    assert "request_score" in {a["technique"] for a in LiveAnalyzer(score_threshold=6).feed(line)}
    log = tmp_path / "a.log"
    log.write_text(line, encoding="utf-8")
    assert main(["logs", str(log), "--min-severity", "HIGH"]) == 0
    assert main(["logs", str(log), "--min-severity", "HIGH", "--score"]) == 1
    monkeypatch.setattr("sys.stdin", io.StringIO(line + "\n"))
    capsys.readouterr()
    assert main(["logs", "-", "--follow", "--json", "--min-severity", "HIGH", "--score"]) == 1
    assert json.loads(capsys.readouterr().out)["technique"] == "request_score"
