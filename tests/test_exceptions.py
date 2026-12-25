import io
import json
import re
import time
from pathlib import Path

import pytest

import sentineld
from sentineld import IgnoreList, LogAnalyzer, scan_request
from sentineld.cli import main
from sentineld.exceptions import body_without, known_techniques
from sentineld.live import LiveAnalyzer

LINE = '192.0.2.{ip} - - [24/Dec/2026:10:00:01 +0300] "GET {path} HTTP/1.1" {status} 5 "{referer}" "{ua}"'
QUOTE = "sqli/quote_comment"


def line(path="/", ip=1, status=200, referer="-", ua="Moz X"):
    return LINE.format(ip=ip, path=path, status=status, referer=referer, ua=ua)


def reported(entries, path="/", body=None, headers=None):
    ignore = IgnoreList(entries)
    found = {f"{f.category}/{f.technique}" for f in scan_request("POST", path, headers, body, ignore)}
    return found, sum(ignore.counts.values())


@pytest.mark.parametrize("entry, path, ignored", [
    (QUOTE, "/a?q=x'--", True),
    (QUOTE + " path=/a", "/a?q=x'--", True),
    (QUOTE + " path=/a", "/ab?q=x'--", False),
    (QUOTE + " path=/a", "/a/b?q=x'--", False),
    (QUOTE + " path=/a/*", "/a/b?q=x'--", True),
    (QUOTE + " path=/a/*", "/a/../b?q=x'--", False),
    (QUOTE + " path=/a/*", "/a/%252e%252e/b?q=x'--", False),
    (QUOTE + " path=/a/*", "/a/..;/b?q=x'--", False),
    (QUOTE + " param=q", "/a?q=x'--", True),
    (QUOTE + " param=q", "/a?p=x'--", False),
    (QUOTE + " param=q", "/a?q=x'--&p=y'--", False),        # the other one is still an attack
    (QUOTE + " param=q path=/b", "/a?q=x'--", False),
    ("xss/script_tag", "/a?q=x'--", False),
])
def test_query(entry, path, ignored):
    found, hits = reported([entry], path)
    assert (QUOTE not in found) is ignored and hits == ignored


def test_two_parameters_need_two_entries():
    assert QUOTE not in reported([QUOTE + " param=q", QUOTE + " param=p"], "/a?q=x'--&p=y'--")[0]


@pytest.mark.parametrize("body, ignored", [
    ("a=1&note=x'--", True), ("a=x'--&note=1", False),
    ('{"note": "x\'--", "a": 1}', True), ('{"a": {"note": ["x\'--"]}}', True), ('{"note": 1, "a": "x\'--"}', False),
    ('{"\\u006eote": "x\'--"}', True)])
def test_body(body, ignored):
    assert (QUOTE not in reported([QUOTE + " param=note"], "/", body)[0]) is ignored


def test_other_json_values_keep_their_spelling():
    assert body_without(r'{"a": "\u0027", "b": {"c": [1, "x"]}, "d": 2}', frozenset(["b"])) == r'{"a": "\u0027", "b": "", "d": 2}'


def test_a_key_inside_a_json_string_is_no_key():
    body = '{"a": "\\"note\\": 1"}'
    assert body_without(body, frozenset(["note"])) == body


def test_a_parameter_entry_does_not_cover_headers():
    headers = {"Referer": "http://a.example/?q=<script>"}
    assert "xss/script_tag" in reported(["xss/script_tag param=q"], headers=headers)[0]
    assert "xss/script_tag" not in reported(["xss/script_tag"], headers=headers)[0]


@pytest.mark.parametrize("entry", [
    "", "  ", "quote_comment", "sqli/quote_coment", "xss/quote_comment", "SQLI/quote_comment", "sigma/none", "*", "sqli/*",
    QUOTE + " path=a", QUOTE + " path=", QUOTE + " path=/a?b=1", QUOTE + " path=/a*b", QUOTE + " params=q", QUOTE + " q",
    QUOTE + " param=a param=b", "recon/request_burst path=/a", "recon/bare_or_missing_ua param=q", "auth/password_guessing param=q",
])
def test_wrong_entry_is_an_error(entry):
    with pytest.raises(ValueError):
        IgnoreList([entry])


def test_a_misspelling_gets_a_suggestion():
    with pytest.raises(ValueError, match="did you mean sqli/quote_comment"):
        IgnoreList(["sqli/quote_coment"])


def test_every_technique_in_the_code_can_be_named():
    package = Path(sentineld.__file__).parent
    code = "".join((package / name).read_text(encoding="utf-8") for name in ("signatures.py", "log_analyzer.py"))
    used = {f"{c}/{t}" for c, t in re.findall(r'"(evasion|recon|auth|score)",\s*"(\w+)"', code)}
    assert len(used) > 12 and used <= set(known_techniques())


def summary(lines, entries, **options):
    analyzer = LogAnalyzer(ignore=IgnoreList(entries, sigma=["r"]), **options)
    analyzer.feed_lines(lines)
    names = {f.technique for f in analyzer.summary()}
    analyzer.summary()                                      # asking twice counts nothing twice
    return names, sum(analyzer._ignore.counts.values()), analyzer


def test_logs():
    lines = [line("/a?q=x'--", ua="curl/8"), line("/b?q=x'--", ua="curl/8")]
    names, hits, analyzer = summary(lines, [QUOTE + " path=/a", "recon/automation_ua:curl/"])
    assert (names, hits) == ({"quote_comment"}, 3)
    assert analyzer.top_offenders() == [("192.0.2.1", 1)]
    assert summary(lines[:1], [QUOTE, "recon/automation_ua:curl/"])[2].top_offenders() == []
    assert summary([line(referer="http://a/?<script>")], ["xss/script_tag"])[:2] == (set(), 1)


def test_sums_over_an_address():
    lines = [line(f"/{i}", status=404) for i in range(6)]
    options = {"enum_distinct_paths": 3, "enum_404_threshold": 3, "burst_threshold": 5}
    assert summary(lines, ["recon/path_enumeration", "recon/request_burst"], **options)[:2] == ({"fuzzing_404s"}, 2)


def test_ignored_signs_do_not_score():
    path = "/?a=see+../../x&b={{name}}&c=<script>"
    assert "request_score" in summary([line(path)], [], score_threshold=6)[0]
    assert "request_score" not in summary([line(path)], ["ssti/template_expr param=b"], score_threshold=6)[0]


def test_live():
    ignore = IgnoreList([QUOTE, "recon/fuzzing_404s"])
    live = LiveAnalyzer(ignore=ignore, enum_404_threshold=2)
    assert [a for _ in range(5) for a in live.feed(line("/a?q=x'--", status=404))] == []
    assert ignore.counts == {QUOTE: 5, "recon/fuzzing_404s": 1}


def test_command_line(tmp_path, capsys, monkeypatch):
    entries, log = tmp_path / "ignore.txt", tmp_path / "a.log"
    entries.write_text(f"# search form\n\n{QUOTE} param=q   # quotes are fine\n", encoding="utf-8")
    log.write_text(line("/a?q=x'--"), encoding="utf-8")
    assert main(["scan", "GET", "/a?q=x'--"]) == 1
    capsys.readouterr()
    assert main(["scan", "GET", "/a?q=x'--", "--ignore-file", str(entries), "--min-severity", "MEDIUM", "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == [] and "1 hit(s) ignored" in captured.err
    assert main(["logs", str(log), "--ignore", QUOTE, "--min-severity", "MEDIUM"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO(line("/a?q=x'--") + "\n"))
    assert main(["logs", "-", "--follow", "--ignore", QUOTE, "--min-severity", "MEDIUM"]) == 0
    assert "1 hit(s) ignored" in capsys.readouterr().err
    assert main(["logs", str(log), "--ignore", "sqli/none"]) == 2
    assert main(["scan", "GET", "/", "--ignore-file", str(tmp_path / "missing")]) == 2


@pytest.mark.parametrize("body", ['{"a":' * 900 + '"\'--"' + "}" * 900, '["\\\\' + '\\"' * 50_000 + '\'--"]', "&a=" * 30_000 + "x'--",
                                  "{" + ",".join(f'"k{i}": "a"' for i in range(8000)) + ', "z": "x\'--"}'])
def test_hostile_body_cannot_stall(body):
    start = time.perf_counter()
    reported([QUOTE + " param=a", "sqli/sql_comment_terminator param=a"], "/", body)
    assert time.perf_counter() - start < 2
