#!/usr/bin/env python3
"""Trains sentineld's classifier for values that no signature describes.

    sh ml/fetch.sh /tmp/sources
    python3 ml/train.py --sources /tmp/sources --exclude unseen.txt --out sentineld/ml_model.json

Cross-validation keeps every source on one side: an attack list or a documentation project is
never in a training fold and its own validation fold. A validation attack that is a near-duplicate
of a training one does not count, and neither does one that a signature reports anyway. The
threshold is the lowest at which at most --false-alarms of the ordinary validation values are
reported, each project weighted so that a large one does not decide alone.

--exclude names files whose values, one per line, are kept for the final measurement. Training
attacks that are near-duplicates of them are dropped. They are used for nothing else.

Requires numpy, scipy and scikit-learn. README.md describes data and results.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, NamedTuple

import numpy as np
import scipy.sparse as sp
from sklearn.linear_model import LogisticRegression

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentineld.ml import BITS, FEATURES, pieces, prepare  # noqa: E402
from sentineld.signatures import Severity, scan_payload  # noqa: E402

from data import collect  # noqa: E402

FOLDS = 5
NEAR = 0.6                          # shared part of all pieces from which two values are near-duplicates
CAPS = {True: 300, False: 3000}     # most weight one source and kind can carry: attacks, ordinary text
SILENT = 3                          # weight of an attack that the signatures miss


class Table(NamedTuple):
    x: sp.csr_matrix
    texts: List[str]
    attack: np.ndarray
    known: np.ndarray       # reported by a signature
    kind: np.ndarray
    group: np.ndarray

    def only(self, keep: np.ndarray) -> "Table":
        rows = np.where(keep)[0]
        return Table(self.x[rows], [self.texts[i] for i in rows], self.attack[rows], self.known[rows],
                     self.kind[rows], self.group[rows])


def matrix(texts: List[str]) -> sp.csr_matrix:
    indices: List[int] = []
    ends = [0]
    for text in texts:
        indices += sorted(pieces(text))
        ends.append(len(indices))
    return sp.csr_matrix((np.ones(len(indices), np.float32), indices, ends), shape=(len(texts), 1 << BITS))


def tabulate(sources: Path) -> Table:
    attacks, ordinary = collect(sources)
    rows = {}
    for v in [*ordinary, *attacks]:         # a text that ordinary sources hold too is no attack
        text = prepare(v.text)
        if text and text not in rows:
            rows[text] = (v, any(f.severity >= Severity.MEDIUM for f in scan_payload(v.text)))
    # The model is never asked about ordinary text that a signature reports.
    rows = {t: (v, known) for t, (v, known) in rows.items() if v.attack or not known}
    values = [v for v, _ in rows.values()]
    return Table(matrix(list(rows)), list(rows), np.array([v.attack for v in values]),
                 np.array([known for _, known in rows.values()]),
                 np.array([v.kind for v in values]), np.array([v.group for v in values]))


def near(x: sp.csr_matrix, others: sp.csr_matrix) -> np.ndarray:
    """Which rows of *x* are near-duplicates of one of *others*."""
    out = np.zeros(x.shape[0], bool)
    size, sizes, turned = np.diff(x.indptr), np.diff(others.indptr), others.T.tocsc()
    for i in range(0, x.shape[0], 200):
        shared = (x[i:i + 200] @ turned).toarray()
        out[i:i + 200] = (shared / (size[i:i + 200, None] + sizes[None] - shared)).max(1) >= NEAR
    return out


def fit(t: Table, rows: np.ndarray, strength: float) -> LogisticRegression:
    counts = Counter(zip(t.group, t.kind))
    weight = np.array([min(1, CAPS[bool(a)] / counts[g, k]) for g, k, a in zip(t.group, t.kind, t.attack)])
    weight[t.attack & ~t.known] *= SILENT
    model = LogisticRegression(C=strength, solver="liblinear", tol=1e-2, max_iter=300, random_state=1)
    return model.fit(scaled(t.x[rows]), t.attack[rows], sample_weight=weight[rows])


def scaled(x: sp.csr_matrix) -> sp.csr_matrix:
    return sp.diags(1 / np.sqrt(np.diff(x.indptr))).dot(x).tocsr()


def folds(t: Table) -> np.ndarray:
    """-1: always trained on. Values made by data.py say nothing about real ones, so they do not validate."""
    projects = sorted(set(t.group[~t.attack]))
    place: Dict[str, int] = {g: i % FOLDS for i, g in enumerate(p for p in projects if not p.startswith("made-"))}
    return np.array([int(hashlib.sha256(g.encode()).hexdigest(), 16) % FOLDS if a else place.get(g, -1)
                     for g, a in zip(t.group, t.attack)])


def cross_validate(t: Table, fold: np.ndarray, strength: float) -> np.ndarray:
    scores = np.full(len(fold), -np.inf)
    for f in range(FOLDS):
        held = fold == f
        scores[held] = fit(t, ~held, strength).decision_function(scaled(t.x[held]))
    return scores


def choose(t: Table, fold: np.ndarray, scores: np.ndarray, rate: float) -> float:
    ordinary = ~t.attack & (fold >= 0)
    counts = Counter(zip(t.group[ordinary], t.kind[ordinary]))
    weight = np.array([min(1, 2000 / counts[g, k]) for g, k in zip(t.group[ordinary], t.kind[ordinary])])
    order = np.argsort(-scores[ordinary], kind="stable")
    reported = np.cumsum(weight[order]) / weight.sum()
    return float(scores[ordinary][order][np.searchsorted(reported, rate)]) + 1e-6


def report(t: Table, fold: np.ndarray, scores: np.ndarray, threshold: float, fresh: np.ndarray) -> None:
    hit = scores >= threshold
    for name, rows in [("missed attacks", fresh), ("ordinary", ~t.attack & (fold >= 0))]:
        print(f"  {name}: {hit[rows].sum()} of {rows.sum()} reported ({hit[rows].mean():.2%})")
        for kind in sorted(set(t.kind[rows])):
            of = rows & (t.kind == kind)
            print(f"    {kind:<10} {hit[of].sum():>5} of {of.sum():>6}  {hit[of].mean():.2%}")


def write(path: Path, model: LogisticRegression, threshold: float) -> None:
    weights = model.coef_[0]
    scale = float(np.abs(weights).max()) / 127
    small = np.round(weights / scale).astype(np.int8)
    data = {"features": FEATURES, "bias": round(float(model.intercept_[0]), 6), "scale": round(scale, 9),
            "threshold": round(threshold, 2), "trained_on": "see ml/README.md and NOTICE",
            "weights": base64.b64encode(small.tobytes()).decode("ascii")}
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sources", type=Path, required=True)
    ap.add_argument("--exclude", type=Path, action="append", default=[])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--strengths", default="1,5,20", help="values of C to compare")
    ap.add_argument("--false-alarms", type=float, default=0.001)
    args = ap.parse_args()

    t = tabulate(args.sources)
    unseen = [prepare(line) for path in args.exclude
              for line in path.read_text(encoding="utf-8", errors="replace").split("\n")]
    if any(unseen):
        drop = t.attack.copy()
        drop[t.attack] = near(t.x[t.attack], matrix(sorted({u for u in unseen if u})))
        print(f"left out {drop.sum()} attacks that resemble the values kept for the final measurement")
        t = t.only(~drop)
    print(f"{t.attack.sum()} attacks, {(t.attack & ~t.known).sum()} of them missed by the signatures; "
          f"{(~t.attack).sum()} ordinary values")

    fold = folds(t)
    fresh = t.attack & ~t.known
    for f in range(FOLDS):
        rows = np.where(fresh & (fold == f))[0]
        fresh[rows] = ~near(t.x[rows], t.x[t.attack & (fold != f)])
    results = []
    for strength in map(float, args.strengths.split(",")):
        scores = cross_validate(t, fold, strength)
        threshold = choose(t, fold, scores, args.false_alarms)
        found = float((scores[fresh] >= threshold).mean())
        print(f"C={strength:g}: threshold {threshold:.2f}, {found:.1%} of the missed attacks", flush=True)
        results.append((found, -strength, threshold, scores))
    _, strength, threshold, scores = max(results, key=lambda r: r[:2])
    report(t, fold, scores, round(threshold, 2), fresh)
    write(args.out, fit(t, np.ones(len(fold), bool), -strength), threshold)
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
