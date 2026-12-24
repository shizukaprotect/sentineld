"""The functions the live demo calls. They run the real engine, inside the
visitor's browser (Pyodide). Each takes text and returns JSON."""

import json

from sentineld import Severity, scan_request
from sentineld.agents.base import SourceFile
from sentineld.agents.development import fix_python, scan_quality, scan_source
from sentineld.live import LiveAnalyzer

_live = LiveAnalyzer(repeat_after=0)


def request(target: str, body: str = "", agent: str = "") -> str:
    found = scan_request("POST" if body else "GET", target or "/", {"User-Agent": agent}, body or None)
    return json.dumps([{"severity": f.severity.name, "name": f"{f.category}/{f.technique}", "text": f.description,
                        "where": f.where} for f in found])


def restart() -> str:
    global _live
    _live = LiveAnalyzer(repeat_after=0)
    return "{}"


def lines(text: str) -> str:
    """Feed log lines to the live analyser; returns the new alerts and the totals."""
    alerts = [a for line in text.split("\n") for a in _live.feed(line)]
    return json.dumps({"alerts": alerts, "parsed": _live.parsed_lines, "unparsed": _live.unparsed_lines})


def code(name: str, text: str) -> str:
    source = SourceFile(name, text)
    found = scan_source(source) + (scan_quality(source) if source.is_python else [])
    found = [f for f in found if f.severity >= Severity.LOW]
    found.sort(key=lambda f: (-f.severity, f.line))
    fixed, reasons, _ = fix_python(source, lambda rule, line: True) if source.is_python else (text, [], ())
    return json.dumps({
        "findings": [{"severity": f.severity.name, "name": f.rule, "text": f.message, "fix": f.fix, "line": f.line}
                     for f in found],
        "fixed": fixed if fixed != text else None, "reasons": reasons})
