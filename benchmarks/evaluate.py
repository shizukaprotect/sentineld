"""
Score the signature engine on labelled data.

    python -m benchmarks.evaluate                      # bundled corpus, both splits
    python -m benchmarks.evaluate --split dev --errors # list what went wrong
    python -m benchmarks.evaluate --external list.txt --label sqli

A value counts as *detected* when it raises any finding at or above --threshold,
and as *classified* when one of those findings has the labelled category. Benign
values are false positives at the threshold, and again at severity >= HIGH.

Values are only ever passed to the detector as strings; nothing is executed.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Optional
from urllib.parse import quote_plus

from sentineld.signatures import Finding, Severity, scan_payload, scan_request

CORPUS = Path(__file__).parent / "corpus"


class Sample(NamedTuple):
    value: str
    label: str
    split: str


def load_corpus(split: str = "all", folder: Path = CORPUS) -> List[Sample]:
    samples = []
    for path in sorted(folder.glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            row = Sample(**json.loads(line))
            if split in ("all", row.split):
                samples.append(row)
    return samples


def load_external(path: str, label: str, limit: int = 0) -> List[Sample]:
    """One value per line, de-duplicated. ``limit`` takes a repeatable random sample."""
    with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
        values = list(dict.fromkeys(line.rstrip("\r\n") for line in fh if line.strip()))
    if 0 < limit < len(values):
        values = random.Random(0).sample(values, limit)
    return [Sample(v, label, "external") for v in values]


def scan(value: str, mode: str = "value", ml: bool = False) -> List[Finding]:
    """``value``: the bare string. ``query``: the string form-encoded into a query
    parameter, as a server log shows it; a value that is a path is requested as is."""
    if mode == "value":
        return scan_payload(value, ml=ml)
    is_target = value.startswith("/") and not any(c.isspace() for c in value)
    return scan_request("GET", value if is_target else "/search?page=1&q=" + quote_plus(value) + "&lang=tr", ml=ml)


def evaluate(samples: Iterable[Sample], mode: str = "value",
             threshold: Severity = Severity.MEDIUM, ml: bool = False) -> dict:
    classes: Dict[str, Counter] = defaultdict(Counter)
    noisy: Counter = Counter()
    errors: List[dict] = []
    size = 0
    start = time.perf_counter()
    for s in samples:
        findings = scan(s.value, mode, ml)
        size += len(s.value)
        hits = [f for f in findings if f.severity >= threshold]
        c = classes[s.label]
        c["n"] += 1
        c["detected"] += bool(hits)
        c["any"] += bool(findings)
        c["high"] += any(f.severity >= Severity.HIGH for f in findings)
        c["classified"] += any(f.category == s.label for f in hits)
        if bool(hits) == (s.label == "benign"):
            names = sorted({f"{f.category}/{f.technique}" for f in hits})
            noisy.update(names)
            errors.append({"label": s.label, "value": s.value, "findings": names})
    seconds = time.perf_counter() - start

    benign = classes.pop("benign", Counter())
    total: Counter = sum(classes.values(), Counter())
    n = total["n"] + benign["n"]
    return {
        "mode": mode,
        "threshold": threshold.name,
        "attack": {**_rates(total), "classes": {k: _rates(classes[k]) for k in sorted(classes)}},
        "benign": {"n": benign["n"], "false_positives": benign["detected"],
                   "fp_rate": _ratio(benign["detected"], benign["n"]),
                   "flagged_any": benign["any"], "flagged_any_rate": _ratio(benign["any"], benign["n"]),
                   "false_positives_high": benign["high"],
                   "fp_rate_high": _ratio(benign["high"], benign["n"]),
                   "by_signature": dict(noisy.most_common())},
        "throughput": {"seconds": round(seconds, 4),
                       "values_per_second": round(n / seconds) if seconds else 0,
                       "chars_per_second": round(size / seconds) if seconds else 0},
        "errors": errors,
    }


def _ratio(part: int, whole: int) -> Optional[float]:
    return round(part / whole, 4) if whole else None


def _rates(c: Counter) -> dict:
    return {"n": c["n"], "recall": _ratio(c["detected"], c["n"]),
            "classified": _ratio(c["classified"], c["n"]), "recall_high": _ratio(c["high"], c["n"])}


def _pct(x: Optional[float]) -> str:
    return "-" if x is None else f"{x:.1%}"


def render(name: str, r: dict, show_errors: bool = False) -> str:
    out = [f"== {name} (as {r['mode']}, threshold {r['threshold']})"]
    if r["attack"]["n"]:
        out.append(f"{'class':<11}{'n':>7}{'recall':>9}{'classified':>12}{'>=HIGH':>9}")
        for label, c in [*r["attack"]["classes"].items(), ("ALL", r["attack"])]:
            out.append(f"{label:<11}{c['n']:>7}{_pct(c['recall']):>9}"
                       f"{_pct(c['classified']):>12}{_pct(c['recall_high']):>9}")
    b = r["benign"]
    if b["n"]:
        out.append(f"benign: {b['n']} values, false positives {b['false_positives']} ({_pct(b['fp_rate'])}), "
                   f">=HIGH {b['false_positives_high']} ({_pct(b['fp_rate_high'])}), "
                   f"any severity {b['flagged_any']} ({_pct(b['flagged_any_rate'])})")
        out += [f"    {count:>5}  {sig}" for sig, count in list(b["by_signature"].items())[:10]]
    t = r["throughput"]
    out.append(f"throughput: {t['values_per_second']:,} values/s, {t['chars_per_second']:,} chars/s")
    if show_errors:
        out += [f"  {'FP  ' if e['label'] == 'benign' else 'MISS'} {e['label']:<9} "
                f"{ascii(e['value'][:160])} {' '.join(e['findings'])}" for e in r["errors"]]
    return "\n".join(out)


def _parse(argv: Optional[List[str]]) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m benchmarks.evaluate", description="Measure detection quality.")
    p.add_argument("--split", choices=["dev", "holdout", "all"], default="all")
    p.add_argument("--mode", choices=["value", "query", "both"], default="both")
    p.add_argument("--threshold", type=str.upper, choices=[s.name for s in Severity], default="MEDIUM")
    p.add_argument("--external", action="append", default=[], metavar="PATH",
                   help="score a local file, one value per line, instead of the corpus (repeatable)")
    p.add_argument("--label", action="append", default=[], metavar="CLASS",
                   help='attack class or "benign"; one per --external, or one for all')
    p.add_argument("--limit", type=int, default=0, help="sample at most N values per external file")
    p.add_argument("--ml", action="store_true", help="also ask the trained model, see ml/")
    p.add_argument("--errors", action="store_true", help="list misses and false positives")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    if len(args.label) == 1:
        args.label *= len(args.external) or 1
    if len(args.label) != len(args.external) and (args.external or args.label):
        p.error("--external and --label must be given in pairs")
    return args


def _load_sets(args: argparse.Namespace) -> list:
    if args.external:
        return [(path, load_external(path, label, args.limit)) for path, label in zip(args.external, args.label)]
    return [(s, load_corpus(s)) for s in ("dev", "holdout") if args.split in ("all", s)]


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse(argv)
    try:
        sets = _load_sets(args)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    modes = ["value", "query"] if args.mode == "both" else [args.mode]
    results = {f"{name}:{mode}": evaluate(samples, mode, Severity[args.threshold], args.ml)
               for name, samples in sets for mode in modes}
    if args.json:
        if not args.errors:
            for r in results.values():
                del r["errors"]
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        print("\n\n".join(render(name, r, args.errors) for name, r in results.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
