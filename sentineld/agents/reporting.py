"""Render a team report as text, JSON, Markdown or SARIF 2.1.0."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List
from urllib.parse import quote

from ..signatures import Severity
from .orchestrator import TeamReport
from .python_flow import PATH_NOTE

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


def printable(text: str) -> str:
    """Escape control characters, so a hostile log line or file name cannot
    drive the terminal or fake extra report lines."""
    return _CONTROL.sub(lambda m: f"\\x{ord(m[0]):02x}", text)


def to_dict(report: TeamReport) -> Dict[str, Any]:
    return {
        "root": report.root,
        "agents": [vars(r) for r in report.runs],
        "findings": [f.to_dict() for f in report.findings],
        "proposals": [{"path": p.path, "reasons": p.reasons, "rules": list(p.rules)} for p in report.proposals],
        "notes": report.notes, "data": report.data,
        "suppressed": report.suppressed, "baselined": report.baselined,
    }


def _counts(report: TeamReport) -> str:
    parts = []
    for sev in sorted(Severity, reverse=True):
        n = sum(1 for f in report.findings if f.severity == sev)
        if n:
            parts.append(f"{n} {sev.name}")
    return ", ".join(parts) or "none"


def as_text(report: TeamReport) -> str:
    out: List[str] = ["Agents"]
    for r in report.runs:
        tail = f"{r.findings} finding(s)" if r.status == "ok" else printable(r.detail)
        out.append(f"  {r.status:<8} {r.agent:<18} {tail}")
    out += ["", f"Findings: {_counts(report)}"]
    for f in report.findings:
        where = f"{f.path}:{f.line}" if f.line else f.path
        out.append(printable(f"  {f.severity.name:<8} {f.rule:<20} {where}  {f.message}".rstrip()))
        if f.evidence:
            out.append(printable(f"           > {f.evidence}"))
        if f.fix:
            out.append(printable(f"           fix: {f.fix}"))
    if report.proposals:
        out += ["", "Approved patches"]
        for p in report.proposals:
            out.append(printable(f"  {p.path}"))
            out += [printable(f"    {x}") for x in p.reasons]
    if report.notes:
        out += ["", "Notes"] + [printable(f"  {n}") for n in report.notes]
    if report.suppressed or report.baselined:
        out += ["", f"Hidden: {report.suppressed} by inline ignore, {report.baselined} by baseline"]
    return "\n".join(out)


def _cell(text: str) -> str:
    text = re.sub(r"([\\`*_\[\]<>|])", r"\\\1", printable(text))
    # Entities keep text from a scanned project from pinging people or becoming a link.
    return text.replace("@", "&#64;").replace("://", "&#58;//").replace("www.", "www&#46;")


def dump_json(data: Any) -> str:
    """Readable JSON in which invisible and invalid characters are escaped."""
    text = json.dumps(data, indent=2, ensure_ascii=False)
    return "\n".join(_CONTROL.sub(lambda m: f"\\u{ord(m[0]):04x}", line) for line in text.split("\n"))


def as_markdown(report: TeamReport) -> str:
    out = ["# sentineld report", "", f"Findings: {_counts(report)}", "",
           "| Agent | Status | Findings | Detail |", "|---|---|---|---|"]
    out += [f"| {r.agent} | {r.status} | {r.findings} | {_cell(r.detail)} |" for r in report.runs]
    if report.findings:
        out += ["", "## Findings", "", "| Severity | Rule | Where | Problem | Fix |", "|---|---|---|---|---|"]
        for f in report.findings:
            where = f"{f.path}:{f.line}" if f.line else f.path
            out.append(f"| {f.severity.name} | {f.rule} | {_cell(where)} | {_cell(f.message)} | {_cell(f.fix)} |")
    if report.notes:
        out += ["", "## Notes", ""] + [f"- {_cell(n)}" for n in report.notes]
    return "\n".join(out)


def as_sarif(report: TeamReport, version: str) -> Dict[str, Any]:
    level = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning"}
    score = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0"}
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    for f in report.findings:
        rule = rules.setdefault(f.rule, {
            "id": f.rule, "shortDescription": {"text": f.message.partition(PATH_NOTE)[0][:200]},
            "help": {"text": f.fix or f.message}, "properties": {"tags": [f.cwe] if f.cwe else []}})
        if f.severity in score and not f.rule.startswith("DEV-"):
            rule["properties"]["security-severity"] = max(
                rule["properties"].get("security-severity", "0"), score[f.severity], key=float)
            if "security" not in rule["properties"]["tags"]:
                rule["properties"]["tags"].append("security")
        result: Dict[str, Any] = {
            "ruleId": f.rule, "level": level.get(f.severity, "note"), "message": {"text": f.message},
            "partialFingerprints": {"sentineld/v1": f.fingerprint}}
        if f.path:
            location: Dict[str, Any] = {"artifactLocation": {"uri": quote(f.path.encode("utf-8", "surrogateescape"))}}
            if f.line:
                location["region"] = {"startLine": f.line}
            result["locations"] = [{"physicalLocation": location}]
        results.append(result)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "sentineld", "version": version, "rules": list(rules.values())}},
                      "results": results}]}


def render(report: TeamReport, fmt: str, version: str) -> str:
    if fmt == "json":
        return dump_json(to_dict(report))
    if fmt == "sarif":
        return dump_json(as_sarif(report, version))
    return as_markdown(report) if fmt == "markdown" else as_text(report)
