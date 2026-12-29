"""The quick check before each signature may only save time, never change a result."""
import random
import re

import pytest

from benchmarks.evaluate import load_corpus
from sentineld import signatures as engine

try:
    from re import _parser as parser          # Python 3.11 and later
except ImportError:
    import sre_parse as parser

OTHER = ""                                    # any character that is in none of the texts
CATEGORY = {"CATEGORY_SPACE": r"\s", "CATEGORY_NOT_SPACE": r"\S", "CATEGORY_WORD": r"\w", "CATEGORY_NOT_WORD": r"\W",
            "CATEGORY_DIGIT": r"\d", "CATEGORY_NOT_DIGIT": r"\D"}


class Automaton:
    """A pattern as states and steps. It accepts at least what the pattern matches:
    anchors, lookarounds and higher limits of repetitions are left out."""

    def __init__(self, pattern, one_space):
        self.steps = []                       # state -> [(accepts, next state)]; accepts is None for a free step
        self.one_space = one_space            # whitespace has been collapsed to " "
        self.start = self.state()
        self.end = self.sequence(parser.parse(pattern), self.start)

    def state(self):
        self.steps.append([])
        return len(self.steps) - 1

    def step(self, accepts, source, target=None):
        target = self.state() if target is None else target
        self.steps[source].append((accepts, target))
        return target

    def sequence(self, items, at):
        for op, arg in items:
            at = self.item(str(op), arg, at)
        return at

    def item(self, op, arg, at):
        if op in ("AT", "ASSERT", "ASSERT_NOT"):
            return at
        if op == "SUBPATTERN":
            return self.sequence(arg[-1], at)
        if op == "BRANCH":
            end = self.state()
            for branch in arg[1]:
                self.step(None, self.sequence(branch, at), end)
            return end
        if op in ("MAX_REPEAT", "MIN_REPEAT"):
            low, high, body = arg
            for _ in range(low):
                at = self.sequence(body, at)
            if high <= 4:
                ends = [at]
                for _ in range(low, high):
                    ends.append(self.sequence(body, ends[-1]))
                at = self.state()
                for end in ends:
                    self.step(None, end, at)
            elif high > low:
                at = self.step(None, at)
                self.step(None, self.sequence(body, at), at)
                at = self.step(None, at)
            return at
        if op == "GROUPREF":
            self.step(lambda c: True, at, at)
            return at
        return self.step(lambda c: self.accepts(op, arg, c), at)

    def accepts(self, op, arg, c):
        if op == "LITERAL":
            return chr(arg) == c
        if op == "NOT_LITERAL":
            return chr(arg) != c
        if op == "ANY":
            return True
        if op == "RANGE":
            return c != OTHER and arg[0] <= ord(c) <= arg[1]
        if op == "CATEGORY":
            if c == OTHER:                    # some character that fits is assumed to exist
                return not (self.one_space and str(arg) == "CATEGORY_SPACE")
            return re.match(CATEGORY[str(arg)], c) is not None
        assert op == "IN", f"unknown element {op}"
        negated = str(arg[0][0]) == "NEGATE"
        if c == OTHER and negated:
            return True
        return negated != any(self.accepts(str(o), a, c) for o, a in arg[negated:])


def letters(pattern):
    """Every character the pattern names, so that OTHER is a character it does not name."""
    def walk(node):
        if isinstance(node, (tuple, list, parser.SubPattern)):
            if len(node) == 2 and str(node[0]) in ("LITERAL", "NOT_LITERAL"):
                yield chr(node[1])
            elif len(node) == 2 and str(node[0]) == "RANGE":
                yield from map(chr, range(node[1][0], min(node[1][1], 0x250) + 1))
            else:
                for child in node:
                    yield from walk(child)
    return set(walk(parser.parse(pattern)))


def characters(pattern, texts, one_space):
    named = sorted(letters(pattern) | set("".join(texts)) | {" "})
    return [c for c in named if c == " " or not one_space or not c.isspace() and c != "\0"] + [OTHER]


def read(sofar, c, texts, one_space):
    """*sofar* and one more character, or None if that is a text to avoid or cannot occur."""
    now = sofar + (c or "\ufffd")
    return None if now.endswith(tuple(texts)) or one_space and now.endswith("  ") else now


def match_without(pattern, texts, one_space=True):
    """A match of *pattern* that contains none of *texts*, or None if there is none."""
    auto = Automaton(pattern, one_space)
    alphabet = characters(pattern, texts, one_space)
    keep = max(map(len, texts))               # only the last characters can still become one of the texts
    begun = {t[:i] for t in texts for i in range(len(t))}
    todo = [(auto.start, "")]
    seen = set()
    while todo:
        state, sofar = todo.pop()
        if state == auto.end:
            return sofar
        tail = next(sofar[i:] for i in range(max(0, len(sofar) - keep), len(sofar) + 1) if sofar[i:] in begun)
        if (state, tail, sofar[-1:] == " ") in seen:
            continue
        seen.add((state, tail, sofar[-1:] == " "))
        for accepts, target in auto.steps[state]:
            after = [sofar] if accepts is None else [read(sofar, c, texts, one_space) for c in alphabet if accepts(c)]
            todo += [(target, text) for text in after if text is not None]
    return None


def patterns(matcher):
    if isinstance(matcher, engine._Seq):
        return [p.pattern for p in matcher._parts]
    if isinstance(matcher, engine._SplitCommand):
        return [matcher._WORD.pattern]
    if isinstance(matcher, (engine._Unless, engine._Climb)):
        matcher = matcher.pattern
    assert not matcher.flags & (re.IGNORECASE | re.VERBOSE | re.DOTALL)
    return [matcher.pattern]


@pytest.mark.parametrize("sig", [s for s in engine._SIGNATURES if s.needs], ids=lambda s: f"{s.category}/{s.technique}")
def test_a_signature_cannot_match_without_what_it_needs(sig):
    for texts in sig.needs:
        assert texts
        # All parts of a sequence have to match, so it is enough if one needs the texts.
        examples = [match_without(p, texts, sig.technique not in engine._MULTILINE) for p in patterns(sig.matcher)]
        assert None in examples, f"{sig.technique} also matches {examples[0]!r}, without any of {texts}"


def test_the_proof_notices_a_wrong_condition():
    assert match_without(r"\bunion\s+select\b", ["union"]) is None
    assert match_without(r"\bunion\s+select\b", ["n s"]) is None
    assert match_without(r"\bunion\s+select\b", ["n s"], one_space=False) is not None
    assert match_without(r"\b(?:union|join)\s+select\b", ["union"]) == "join select"
    assert match_without(r"a[^b]?c", ["ac"]) is not None
    assert match_without(r"[a-f]x{2,9}", ["xx"]) is None


def test_conditions_belong_to_a_listed_technique():
    listed = [s.technique for s in engine._SIGNATURES]
    for technique, entries in engine._NEEDS.items():
        assert 0 < len(entries) <= listed.count(technique), technique


def everything_runs(marks, only):
    return tuple((s, ()) for s in engine._SIGNATURES if only in ("", s.category))


def test_results_are_the_same_as_without_the_check(monkeypatch):
    rng = random.Random(7)
    texts = sorted({t for s in engine._SIGNATURES for c in s.needs for t in c})
    glue = ["", " ", "\n", "/**/", "a", "1", "'", "=", "%27", "\u00a0", "(", "\x00"]
    values = [s.value for s in load_corpus()]
    values += ["".join(rng.choice(texts) + rng.choice(glue) for _ in range(rng.randint(1, 12))) for _ in range(3000)]
    values += [a[:rng.randint(1, 40)] + rng.choice(glue) + b[-rng.randint(1, 40):] for a, b in zip(values, values[7:])]
    requests = [("/?a=" + v[:60], {"X-Note": v, "Cookie": v}, "b=" + v) for v in values[::20]]

    def run():
        return [engine.scan_payload(v) for v in values], [engine.scan_request("POST", *r) for r in requests]
    quick = run()
    monkeypatch.setattr(engine, "_candidates", everything_runs)
    assert quick == run()


def test_what_is_remembered_stays_bounded():
    for i in range(1 << len(engine._MARKS)):
        if i % 7 == 0:
            engine._candidates(frozenset(c for n, c in enumerate(sorted(engine._MARKS)) if i >> n & 1), "")
    info = engine._candidates.cache_info()
    assert info.currsize <= info.maxsize == 1024
