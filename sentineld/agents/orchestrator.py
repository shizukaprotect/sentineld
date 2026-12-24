"""Runs the agent team: ordering, parallelism, timeouts and failure isolation."""

from __future__ import annotations

import queue
import re
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional

from .base import Agent, AgentContext, AgentFinding, AgentOutput, Proposal

_IGNORE = re.compile(r"sentineld:\s*ignore(?:\[([A-Za-z0-9_,\s-]+)\])?")


@dataclass
class AgentRun:
    agent: str
    team: str
    status: str               # "ok", "skipped", "failed" or "timeout"
    seconds: float = 0.0
    detail: str = ""
    findings: int = 0


@dataclass
class TeamReport:
    root: str
    runs: List[AgentRun] = field(default_factory=list)
    findings: List[AgentFinding] = field(default_factory=list)
    proposals: List[Proposal] = field(default_factory=list)   # approved ones only
    notes: List[str] = field(default_factory=list)
    data: Dict[str, dict] = field(default_factory=dict)
    suppressed: int = 0
    baselined: int = 0

    @property
    def failed(self) -> List[AgentRun]:
        return [r for r in self.runs if r.status in ("failed", "timeout")]


def is_suppressed(finding: AgentFinding, ctx: AgentContext) -> bool:
    """True if the reported line carries ``sentineld: ignore`` or ``ignore[RULE]``."""
    source = ctx.file(finding.path) if finding.path and finding.line else None
    if not source or finding.line > len(source.lines):
        return False
    m = _IGNORE.search(source.lines[finding.line - 1])
    if not m:
        return False
    return m[1] is None or finding.rule in {r.strip() for r in m[1].split(",")}


class Orchestrator:
    """Run agents in parallel, each one starting once its ``after`` set is done.

    An agent that raises or times out is reported and the others carry on. Python
    cannot kill a thread, so a timed-out agent is abandoned: its late result is
    discarded, and it cannot keep the process alive because it is a daemon.
    """

    def __init__(self, agents: Iterable[Agent], timeout: float = 600.0, max_workers: int = 8):
        self.agents = list(agents)
        self.timeout = timeout
        self.max_workers = max(1, max_workers)
        names = [a.name for a in self.agents]
        doubled = [n for n, c in Counter(names).items() if c > 1]
        if doubled:
            raise ValueError(f"duplicate agent name(s): {', '.join(doubled)}")
        self._check_cycles()

    def _check_cycles(self) -> None:
        names = {a.name for a in self.agents}
        waiting = {a.name: {d for d in a.after if d in names} for a in self.agents}
        while waiting:
            ready = [n for n, deps in waiting.items() if not deps & waiting.keys()]
            if not ready:
                raise ValueError(f"agents depend on each other: {', '.join(sorted(waiting))}")
            for n in ready:
                del waiting[n]

    def run(self, ctx: AgentContext, baseline: Optional[Dict[str, int]] = None) -> TeamReport:
        report = TeamReport(root=str(ctx.root), notes=list(ctx.load_notes))
        pending = {a.name: a for a in self.agents}
        running: Dict[str, float] = {}          # agent name -> start time
        done: Dict[str, AgentRun] = {}
        inbox: "queue.Queue" = queue.Queue()

        def work(agent: Agent) -> None:
            try:
                reason = agent.skip_reason(ctx)
                inbox.put((agent, reason, None if reason else agent.run(ctx), None))
            except Exception as exc:       # one broken agent must not stop the team
                inbox.put((agent, None, None, exc))

        while pending or running:
            self._start_ready(pending, running, done, work)
            limits = {n: self._limit(n, ctx) for n in running}
            wait = min(start + limits[n] for n, start in running.items()) - time.monotonic()
            try:
                agent, reason, output, error = inbox.get(timeout=max(0.0, wait))
            except queue.Empty:
                self._expire(running, done, limits)
                continue
            if agent.name not in running:
                continue                    # late result of an agent that timed out
            took = time.monotonic() - running.pop(agent.name)
            entry = AgentRun(agent.name, agent.team, "ok", took)
            if error is not None:
                entry.status, entry.detail = "failed", f"{type(error).__name__}: {error}"
            elif reason:
                entry.status, entry.detail = "skipped", reason
            else:
                self._accept(agent, output or AgentOutput(), ctx, report, entry)
            done[agent.name] = entry

        report.runs = [done[a.name] for a in self.agents]
        self._finish(ctx, report, baseline)
        return report

    def _start_ready(self, pending: Dict[str, Agent], running: Dict[str, float], done: Dict[str, AgentRun],
                     work: Callable[[Agent], None]) -> None:
        """Start agents whose dependencies are done, as far as there is room."""
        names = {a.name for a in self.agents}
        for name, agent in list(pending.items()):
            if len(running) >= self.max_workers:
                break
            if all(d in done for d in agent.after if d in names):
                del pending[name]
                running[name] = time.monotonic()
                threading.Thread(target=work, args=(agent,), daemon=True, name=f"agent-{name}").start()

    def _expire(self, running: Dict[str, float], done: Dict[str, AgentRun], limits: Dict[str, float]) -> None:
        """Give up on the agents that have used up their time."""
        now = time.monotonic()
        for n, start in list(running.items()):
            if now - start >= limits[n]:
                del running[n]
                done[n] = AgentRun(n, self._agent(n).team, "timeout", now - start, f"no result within {limits[n]:g}s")

    def _agent(self, name: str) -> Agent:
        return next(a for a in self.agents if a.name == name)

    def _limit(self, name: str, ctx: AgentContext) -> float:
        # The test agent enforces its own limit on two runs of the suite.
        return ctx.test_timeout * 2 + 60 if name == "test-runner" else self.timeout

    @staticmethod
    def _accept(agent, output, ctx, report, entry) -> None:
        kept = []
        for f in output.findings:
            f.agent = agent.name
            if is_suppressed(f, ctx):
                report.suppressed += 1
            else:
                kept.append(f)
        output.findings = kept
        entry.findings = len(kept)
        ctx.results[agent.name] = output
        report.findings += kept
        report.notes += [f"{agent.name}: {n}" for n in output.notes]
        if output.data:
            report.data[agent.name] = output.data

    @staticmethod
    def _finish(ctx, report, baseline) -> None:
        # Other agents quote source lines; drop the quote where it holds a secret.
        secret = {(f.path, f.line) for f in report.findings if f.rule.startswith("SEC-")}
        for f in report.findings:
            if (f.path, f.line) in secret and not f.rule.startswith("SEC-"):
                f.evidence = "(line contains a secret)"
        if baseline:
            budget = Counter(baseline)
            fresh = []
            for f in report.findings:
                if budget[f.fingerprint] > 0:
                    budget[f.fingerprint] -= 1
                    report.baselined += 1
                else:
                    fresh.append(f)
            report.findings = fresh
        report.findings.sort(key=lambda f: (-f.severity, f.path, f.line, f.rule))
        # Only what the last gate that ran let through counts as approved.
        for gate in ("test-runner", "patch-reviewer"):
            if gate in ctx.results:
                report.proposals = ctx.results[gate].proposals
                break
