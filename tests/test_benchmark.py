"""Regression floors for detection quality, plus the behaviour behind them."""
import json

import pytest

from benchmarks.evaluate import evaluate, load_corpus, load_external, main
from sentineld import LogAnalyzer, Severity, scan_payload


def found(value, minimum=Severity.MEDIUM):
    return {f.category for f in scan_payload(value) if f.severity >= minimum}


@pytest.mark.parametrize("mode", ["value", "query"])
@pytest.mark.parametrize("split, recall, classified", [("dev", .96, .95), ("holdout", .93, .93)])
def test_quality_floors(split, mode, recall, classified):
    r = evaluate(load_corpus(split), mode)
    assert r["attack"]["recall"] >= recall, r["errors"]
    assert r["attack"]["classified"] >= classified, r["errors"]
    assert r["benign"]["fp_rate"] <= .02 and r["benign"]["fp_rate_high"] <= .02, r["errors"]
    for name, c in r["attack"]["classes"].items():
        assert c["recall"] >= .5, name


def test_corpus_is_well_formed():
    rows = load_corpus()
    assert len({r.value for r in rows}) == len(rows)
    assert {r.split for r in rows} == {"dev", "holdout"}
    labels = {r.label for r in rows if r.split == "holdout"}
    assert labels == {r.label for r in rows if r.split == "dev"} and "benign" in labels


@pytest.mark.parametrize("value", [
    "$(document).ready(function() { $('#menu').show(); });",
    "Run `npm install`, the `id` column is the key",
    "Hello {{first_name}}, total: ${total}",
    "student union select committee minutes",
    "/* note */ .card { margin: 0 }",
    "import x from '../../lib/x'",
    "UCWEB/2.0 (MIDP-2.0; U; Adr 4.4.4; id; SM-J100H) U2/1.0.0 Mobile",
    "/sso?return=https%3A%2F%2Fa.example%2Flogin%3Fnext%3Dhttps%253A%252F%252Fb.example%252Fhome",
])
def test_ordinary_text_stays_below_medium(value):
    assert found(value) == set()


@pytest.mark.parametrize("value, category", [
    ("&lt;script&gt;alert(1)&lt;/script&gt;", "xss"),
    (r"\u003cscript\u003ealert(1)", "xss"),
    ("%c0%ae%c0%ae/%c0%ae%c0%ae/%c0%ae%c0%ae/x", "traversal"),
    ("%uff0e%uff0e%u2215%uff0e%uff0e%u2215%uff0e%uff0e%u2215x", "traversal"),
])
def test_disguised_payloads_are_decoded(value, category):
    assert category in found(value, Severity.HIGH)


def test_nested_encoding_is_high_only_when_it_hides_something():
    def severity(value):
        return next(f.severity for f in scan_payload(value) if f.technique == "multi_layer_url_encoding")
    assert severity("next=%252Fhome%253Fa%253D1") == Severity.LOW
    assert severity("q=%253Cscript%253Ealert(1)") == Severity.HIGH


@pytest.mark.parametrize("query, category", [
    ("user[$ne]=x", "nosql"), ("u=*)(uid=*", "ldap"), ("x=%3C!ENTITY%20a%20SYSTEM%20%22b%22%3E", "xxe"),
    ("u=http://169.254.169.254/", "ssrf"), ("l=en%0d%0aSet-Cookie:%20a=b", "crlf"),
])
def test_new_classes_reach_the_log_analyzer(query, category):
    a = LogAnalyzer()
    a.feed_lines([f'192.0.2.1 - - [24/Dec/2026:10:00:01 +0300] "GET /?{query} HTTP/1.1" 200 1 "-" "Moz X"'])
    assert category in {f.category for f in a.summary()}


def test_external_file(tmp_path, capsys):
    path = tmp_path / "list.txt"
    path.write_text("' OR 1=1 --\n\n' OR 1=1 --\nhello\n", encoding="utf-8")
    assert [s.value for s in load_external(str(path), "sqli")] == ["' OR 1=1 --", "hello"]
    assert main(["--external", str(path), "--label", "sqli", "--mode", "value", "--json"]) == 0
    (result,) = json.loads(capsys.readouterr().out).values()
    assert result["attack"]["classes"]["sqli"] == {"n": 2, "recall": .5, "classified": .5, "recall_high": .5}
    assert main(["--external", str(tmp_path / "missing"), "--label", "sqli"]) == 2


def test_external_needs_a_label():
    with pytest.raises(SystemExit):
        main(["--external", "x"])
