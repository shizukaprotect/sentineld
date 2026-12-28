"""Run the agents inside GitHub Actions; action.yml calls this.

Reads SENTINELD_* variables, writes a SARIF file, the job summary and the step's outputs.
Exit code: 0 passed, 1 findings at "fail-on" or above, 2 wrong input or incomplete scan.

The project may come from a stranger's pull request. Its file names and lines are printed
only while the runner ignores workflow commands, and reports are never written through its
symbolic links.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any, Dict, Mapping, Optional
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentineld import Severity, __version__  # noqa: E402
from sentineld.agents import AgentContext, Orchestrator, TeamReport, select_agents  # noqa: E402
from sentineld.agents.cli import _disarm, _stall_guard  # noqa: E402
from sentineld.agents.patching import write_output  # noqa: E402
from sentineld.agents.reporting import as_sarif, dump_json, printable, render  # noqa: E402

SUMMARY_LIMIT = 900_000         # bytes; GitHub drops a summary of more than 1 MiB


def command(kind: str, text: str) -> None:
    """Print a workflow command; *text* cannot end it early or start another."""
    text = printable(text).replace("%", "%25")
    print(f"::{kind} title=sentineld::{text}", flush=True)


def show(text: str) -> None:
    """Print text from the scanned project while workflow commands are switched off."""
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}\n{text}\n::{token}::", flush=True)


def severity(name: str, value: str) -> Severity:
    try:
        return Severity[value.strip().upper()]
    except KeyError:
        raise ValueError(f"{name}: {value!r} is not one of {', '.join(s.name for s in Severity)}") from None


def project_folder(workspace: Path, path: str) -> Path:
    root = (workspace / path).resolve()
    if root != workspace and workspace not in root.parents:
        raise ValueError(f"path: {path!r} leads out of the workspace")
    return root


def repository_prefix(root: Path, workspace: Path) -> str:
    """Where *root* lies in its repository, as code scanning wants paths from the top."""
    top = root
    while top != workspace and not (top / ".git").is_dir():     # in a submodule .git is a file
        top = top.parent
    inside = root.relative_to(top).as_posix()
    return "" if inside == "." else quote(inside.encode("utf-8", "surrogateescape")) + "/"


def sarif(report: TeamReport, prefix: str) -> str:
    data = as_sarif(report, __version__)
    for result in data["runs"][0]["results"]:
        for location in result.get("locations", []):
            place: Dict[str, Any] = location["physicalLocation"]
            place["artifactLocation"]["uri"] = prefix + place["artifactLocation"]["uri"]
            place.setdefault("region", {"startLine": 1})        # a finding about a whole file
    return dump_json(data) + "\n"


def read_baseline(path: Path) -> Dict[str, int]:
    data = json.loads(path.read_text(encoding="utf-8"))
    counts = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(counts, dict) or not all(isinstance(n, int) for n in counts.values()):
        raise ValueError(f"{path} is not a baseline file")
    return counts


def shorten(text: str) -> str:
    raw = text.encode("utf-8", "backslashreplace")
    if len(raw) <= SUMMARY_LIMIT:
        return text
    kept = raw[:SUMMARY_LIMIT].decode("utf-8", "ignore").rsplit("\n", 1)[0]
    return kept + "\n\nThe rest did not fit here; the SARIF file has all findings."


def append(variable: str, text: str, env: Mapping[str, str]) -> None:
    if env.get(variable):
        with open(env[variable], "a", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")


class Inputs:
    """What the workflow asked for; a wrong value raises ValueError."""

    def __init__(self, env: Mapping[str, str]):
        self.workspace = Path(env.get("GITHUB_WORKSPACE") or ".").resolve()
        self.root = project_folder(self.workspace, env.get("SENTINELD_PATH") or ".")
        self.lowest = severity("min-severity", env.get("SENTINELD_MIN_SEVERITY") or "MEDIUM")
        self.limit = self._limit((env.get("SENTINELD_FAIL_ON") or "HIGH").strip())
        self.team = (env.get("SENTINELD_TEAM") or "security").strip()
        if self.team not in ("security", "dev", "all"):
            raise ValueError(f"team: {self.team!r} is not security, dev or all")
        self.sarif = self._sarif(env.get("SENTINELD_SARIF") or "", env.get("RUNNER_TEMP") or ".")
        known = env.get("SENTINELD_BASELINE")
        self.baseline = read_baseline(self.workspace / known) if known else None

    def _limit(self, wanted: str) -> Optional[Severity]:
        if wanted.lower() == "never":
            return None
        limit = severity("fail-on", wanted)
        if limit < self.lowest:
            raise ValueError(f"fail-on ({limit.name}) must not be below min-severity ({self.lowest.name})")
        return limit

    def _sarif(self, wanted: str, temp: str) -> Path:
        target = self.workspace / (wanted or Path(temp) / "sentineld.sarif")
        if printable(str(target)) != str(target):
            raise ValueError("sarif-file: control characters are not allowed")
        return target


def scan(env: Mapping[str, str]) -> int:
    want = Inputs(env)
    # A report that came with the project must neither be scanned nor be taken for this one.
    write_output(str(want.sarif), "", want.workspace)
    want.sarif.unlink()
    try:
        team = Orchestrator(select_agents(want.team), heartbeat=_stall_guard())
        report = team.run(AgentContext.for_path(want.root), want.baseline)
    finally:
        _disarm()
    report.findings = [f for f in report.findings if f.severity >= want.lowest]

    show(render(report, "text", __version__))
    append("GITHUB_STEP_SUMMARY", shorten(render(report, "markdown", __version__)), env)
    write_output(str(want.sarif), sarif(report, repository_prefix(want.root, want.workspace)), want.workspace)
    append("GITHUB_OUTPUT", f"findings={len(report.findings)}\nsarif-file={want.sarif}", env)
    return verdict(report, want.limit)


def verdict(report: TeamReport, limit: Optional[Severity]) -> int:
    if report.failed:
        command("error", f"incomplete scan, not finished: {', '.join(r.agent for r in report.failed)}")
        return 2
    count = sum(limit is not None and f.severity >= limit for f in report.findings)
    if limit is not None and count:
        command("error", f"{count} finding(s) at {limit.name} or above; see the job summary")
        return 1
    return 0


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        return scan(os.environ)
    except (OSError, ValueError) as exc:
        command("error", str(exc))
        return 2


if __name__ == "__main__":
    sys.exit(main())
