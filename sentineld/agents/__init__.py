"""
A team of cooperating agents for defending and developing a project.

    from sentineld.agents import run_team
    report = run_team("path/to/project")
    for f in report.findings:
        print(f.severity.name, f.rule, f.path, f.line, f.message)

Agents only read and propose. Project files change only through
``patching.write_proposals`` (the ``--apply`` option), and project code runs only
when ``run_tests`` is set.
"""

from typing import List, Optional, Sequence

from .base import Agent, AgentContext, AgentFinding, AgentOutput, Proposal, SourceFile
from .code_security import PolyglotSecurityAgent, PythonSecurityAgent, SecretsAgent
from .development import FixerAgent, QualityAgent, ReviewerAgent, TestGapAgent, TestRunnerAgent
from .devteam import DevResult, DevTeam
from .infra_security import (ConfigAgent, CorrelatorAgent, DependencyAgent, HostAgent, IntegrityAgent,
                             LogAgent, ResponderAgent)
from .llm import ClaudeProvider, LLMError
from .orchestrator import AgentRun, Orchestrator, TeamReport
from .patching import unified_diff, write_proposals

AGENT_TYPES = (
    SecretsAgent, PythonSecurityAgent, PolyglotSecurityAgent, ConfigAgent, DependencyAgent,
    IntegrityAgent, LogAgent, HostAgent, CorrelatorAgent, ResponderAgent,
    QualityAgent, TestGapAgent, FixerAgent, ReviewerAgent, TestRunnerAgent,
)


def select_agents(team: str = "all", names: Optional[Sequence[str]] = None) -> List[Agent]:
    """Build agents by team ("security", "dev", "all") or by explicit names."""
    agents = [t() for t in AGENT_TYPES]
    if names:
        unknown = set(names) - {a.name for a in agents}
        if unknown:
            raise ValueError(f"unknown agent(s): {', '.join(sorted(unknown))}")
        return [a for a in agents if a.name in names]
    if team not in ("all", "security", "dev"):
        raise ValueError(f"unknown team {team!r}")
    return [a for a in agents if team in ("all", a.team)]


def run_team(root, team: str = "all", names: Optional[Sequence[str]] = None, timeout: float = 600.0,
             baseline=None, **options) -> TeamReport:
    """Scan *root* with a team of agents. *options* go to :class:`AgentContext`."""
    return Orchestrator(select_agents(team, names), timeout).run(
        AgentContext.for_path(root, **options), baseline)


__all__ = [
    "AGENT_TYPES", "Agent", "AgentContext", "AgentFinding", "AgentOutput", "AgentRun", "ClaudeProvider",
    "DevResult", "DevTeam", "LLMError", "Orchestrator", "Proposal", "SourceFile", "TeamReport",
    "run_team", "select_agents", "unified_diff", "write_proposals",
]
