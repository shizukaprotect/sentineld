"""
One verdict for a whole request.

A single weak sign is common in ordinary traffic; several different ones in the same
request are not. Each technique found is worth points by its severity, once per request,
and a request that reaches the threshold is suspicious as a whole:

    from sentineld import scan_request, score_findings

    score = score_findings(scan_request("GET", "/?q=..."))
    if score.reached:
        print(score.points, score.counted)

*sensitivity* decides which signs count:

    1  MEDIUM and above
    2  also LOW signs of an attack, such as a mention of a <script> tag (default)
    3  also LOW signs of a disguise or a script, such as a URL encoded twice or a curl
       user agent; these are part of much legitimate traffic
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable

from .signatures import Finding, Severity

POINTS = {Severity.INFO: 0, Severity.LOW: 2, Severity.MEDIUM: 4, Severity.HIGH: 8, Severity.CRITICAL: 12}
# One HIGH sign, two MEDIUM ones, a MEDIUM and a LOW one, or three LOW ones.
DEFAULT_THRESHOLD = 6
DEFAULT_SENSITIVITY = 2
SENSITIVITIES = (1, 2, 3)
_CIRCUMSTANTIAL = ("evasion", "recon")


@dataclass(frozen=True)
class Score:
    points: int
    threshold: int
    sensitivity: int
    counted: Dict[str, int]     # "category/technique" -> its points

    @property
    def reached(self) -> bool:
        return self.points >= self.threshold


def check_settings(threshold: int, sensitivity: int) -> None:
    if threshold < 1:
        raise ValueError("the score threshold must be 1 or more")
    if sensitivity not in SENSITIVITIES:
        raise ValueError("sensitivity must be 1, 2 or 3")


def _counts(f: Finding, sensitivity: int) -> bool:
    if f.severity >= Severity.MEDIUM:
        return True
    return sensitivity >= (3 if f.category in _CIRCUMSTANTIAL else 2)


def score_findings(findings: Iterable[Finding], threshold: int = DEFAULT_THRESHOLD,
                   sensitivity: int = DEFAULT_SENSITIVITY) -> Score:
    """Add up the findings of one request."""
    check_settings(threshold, sensitivity)
    counted: Dict[str, int] = {}
    for f in findings:
        points = POINTS[f.severity]
        name = f"{f.category}/{f.technique}"
        if points and _counts(f, sensitivity):
            counted[name] = max(points, counted.get(name, 0))
    return Score(sum(counted.values()), threshold, sensitivity, counted)
