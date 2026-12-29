"""A long JSON body is scanned in pieces. That must find what a scan of the whole text finds."""
import json
import random

import pytest

from benchmarks.evaluate import load_corpus
from sentineld import signatures as engine
from sentineld.signatures import Severity, scan_request

FILLER = [{"id": i, "name": f"Item {i}", "url": f"https://shop.example/items/{i}", "note": "Ships from stock & fits < 5 kg"}
          for i in range(60)]


def found(body):
    return {(f.category, f.technique, f.severity) for f in scan_request("POST", "/api", {}, body) if f.severity >= Severity.MEDIUM}


@pytest.fixture(params=[None, 2], ids=["compact", "indented"])
def indent(request):
    return request.param


def test_ordinary_documents_raise_nothing(indent):
    assert not found(json.dumps(FILLER, indent=indent))


def test_an_attack_is_found_wherever_it_stands(indent):
    attacks = [s.value for s in load_corpus() if s.label != "benign"]
    rng = random.Random(3)
    for value in rng.sample(attacks, 120):
        short = found(json.dumps({"q": value}))
        at = rng.randrange(len(FILLER))
        long = found(json.dumps(FILLER[:at] + [{"q": value}] + FILLER[at:], indent=indent))
        assert short <= long, (value, short - long)


def test_pieces_change_no_result(monkeypatch, indent):
    rng = random.Random(4)
    values = [s.value for s in load_corpus()]
    bodies = [json.dumps(FILLER[:20] + [{rng.choice(["q", "cmd", "file", "say \"hi\""]): rng.choice(values)} for _ in range(6)], indent=indent)
              for _ in range(80)]
    pieces = [found(b) for b in bodies]
    monkeypatch.setattr(engine, "_scan_document", engine.scan_payload)
    assert pieces == [found(b) for b in bodies]


@pytest.mark.parametrize("attack", [{"$ne": None}, {"$where": "sleep(1000)"}, {"__proto__": {"admin": True}}, {"cmd": "id"},
                                    {"template": "http://198.51.100.7/shell.php"}])
def test_an_attack_made_of_structure_is_found_at_every_distance(attack):
    want = found(json.dumps(attack))
    assert want
    for size in range(0, 1200, 37):
        assert want <= found(json.dumps([{"pad": "x" * size}, attack, FILLER])), size


def test_both_values_of_a_name_given_twice_are_scanned():
    assert found('{"q": "admin\' or 1=1-- ", "q": "ok"}')
    assert found('{"q": "\' or ascii(x) is null or 1 like 1-- ", "q": "ok", "rest": ' + json.dumps(FILLER) + "}")
