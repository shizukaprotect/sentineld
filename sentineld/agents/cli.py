"""The ``sentineld agents`` and ``sentineld dev`` commands."""

from __future__ import annotations

import gc
import json
import signal
import sys
from pathlib import Path
from typing import Callable

from . import (AGENT_TYPES, AgentContext, ClaudeProvider, DevTeam, Orchestrator, TeamReport, select_agents,
               unified_diff, write_proposals)
from .devteam import describe
from .infra_security import hash_tree
from .patching import write_output
from .reporting import dump_json, printable, render


def _say(text: str) -> None:
    print(printable(text), file=sys.stderr)


def _stall_guard() -> Callable[[], None]:
    """A regular expression cannot be interrupted from another thread. If the main
    thread gets no turn for 30 s of CPU time, let the system end the process
    rather than let one hostile file hold it for hours."""
    if not hasattr(signal, "ITIMER_PROF"):
        return lambda: None
    return lambda: signal.setitimer(signal.ITIMER_PROF, 30) and None


def _disarm() -> None:
    if hasattr(signal, "ITIMER_PROF"):
        signal.setitimer(signal.ITIMER_PROF, 0)


def _cmd_list(args) -> int:
    if args.json:
        print(json.dumps([{"name": a.name, "team": a.team, "description": a.description} for a in AGENT_TYPES], indent=2))
    else:
        for a in AGENT_TYPES:
            print(f"{a.team:<9} {a.name:<18} {a.description}")
    return 0


def _cmd_snapshot(args) -> int:
    root, out = Path(args.path).resolve(), Path(args.output)
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {args.path}")
    files = hash_tree(root, exclude=[out])
    write_output(args.output, json.dumps({"version": 1, "files": files}, indent=1, sort_keys=True) + "\n", root)
    _say(f"recorded {len(files)} file(s) in {out}")
    return 0


def _context(args) -> AgentContext:
    return AgentContext.for_path(
        args.path, logs=args.log or [], scan_host=args.host_scan, run_tests=args.run_tests,
        test_timeout=args.test_timeout, integrity_db=Path(args.integrity_db) if args.integrity_db else None,
        advisories=Path(args.advisories) if args.advisories else None, allow_ips=args.allow_ip or [])


def _save_results(args, report: TeamReport, root: Path) -> None:
    """Write the baseline and the patch, and apply the changes, as asked for."""
    if args.write_baseline:
        counts = report.fingerprints        # includes what an older --baseline hides
        write_output(args.write_baseline,
                     json.dumps({"version": 1, "findings": counts}, indent=1, sort_keys=True) + "\n", root)
        _say(f"baseline with {sum(counts.values())} finding(s) written to {args.write_baseline}")
    if args.patch:
        write_output(args.patch, unified_diff(report.proposals), root)
        _say(f"{len(report.proposals)} approved file change(s) written to {args.patch}")
    if args.apply:
        for path in write_proposals(root, report.proposals):
            _say(f"changed {path}")


def _cmd_run(args) -> int:
    agents = select_agents(args.team, args.agents.split(",") if args.agents else None)
    ctx = _context(args)
    baseline = None
    if args.baseline:
        data = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        baseline = data.get("findings") if isinstance(data, dict) else None
        if not isinstance(baseline, dict) or not all(isinstance(n, int) for n in baseline.values()):
            raise ValueError(f"{args.baseline} is not a baseline file")
    # Syntax trees are many objects at once and no garbage. Looking for some every 700 of them takes a quarter of the time.
    collect_every = gc.get_threshold()
    gc.set_threshold(max(50_000, collect_every[0]), *collect_every[1:])
    try:
        report = Orchestrator(agents, args.timeout, heartbeat=_stall_guard()).run(ctx, baseline)
    finally:
        gc.set_threshold(*collect_every)
        _disarm()
    _save_results(args, report, ctx.root)

    blocking = [f for f in report.findings if f.severity >= args.min_severity]
    report.findings = blocking
    from .. import __version__
    text = render(report, "json" if args.json else args.format, __version__)
    if args.output:
        write_output(args.output, text + "\n", ctx.root)
    else:
        print(text)
    if report.failed:
        return 2            # an incomplete scan must not look like a clean one
    return 0 if args.write_baseline or not blocking else 1


def _cmd_dev(args) -> int:
    provider = ClaudeProvider(model=args.model, max_calls=args.max_calls)
    if not args.allow_upload:
        _say(f"This sends the file list and the contents of relevant files to {provider.base_url}. "
             "Files containing secrets are held back. Add --allow-upload to agree.")
        return 2
    team = DevTeam(args.path, provider, rounds=args.rounds, run_tests=args.run_tests,
                   test_timeout=args.test_timeout, log=_say)
    if team.withheld:
        _say(f"not sent, contains secrets: {', '.join(team.withheld)}")
    result = team.run(args.task)
    _say(f"{provider.calls} model call(s), {provider.input_tokens} tokens in, {provider.output_tokens} out")
    if args.patch:
        write_output(args.patch, result.patch, team.root)
    if args.json:
        print(dump_json({**describe(result), "patch": result.patch}))
    elif not args.patch:
        safe = "\n".join(map(printable, result.patch.split("\n"))) if sys.stdout.isatty() else result.patch
        sys.stdout.write(safe)
    if not result.approved:
        _say(f"NOT approved after {result.rounds} round(s):")
        for issue in result.issues:
            for line in issue.split("\n"):
                _say(f"  {line}")
        return 1
    _say(f"approved in round {result.rounds}; tests: {result.tests}")
    if args.apply:
        for path in write_proposals(team.root, result.proposals):
            _say(f"changed {path}")
    return 0


def register(sub, common) -> None:
    """Add the agent commands to the main parser's subcommands."""
    pa = sub.add_parser("agents", help="run the multi-agent team on a project").add_subparsers(
        dest="agents_command", required=True)

    pl = pa.add_parser("list", parents=[common], help="list the agents")
    pl.set_defaults(func=_cmd_list)

    ps = pa.add_parser("snapshot", parents=[common], help="record file hashes for the integrity agent")
    ps.add_argument("path")
    ps.add_argument("--output", required=True, metavar="FILE", help="keep it outside the project")
    ps.set_defaults(func=_cmd_snapshot)

    pr = pa.add_parser("run", parents=[common], help="scan a project")
    pr.add_argument("path", nargs="?", default=".")
    pr.add_argument("--team", choices=["all", "security", "dev"], default="all")
    pr.add_argument("--agents", metavar="A,B", help="run only these agents")
    pr.add_argument("--log", action="append", metavar="FILE", help="access log to correlate (repeatable)")
    pr.add_argument("--allow-ip", action="append", metavar="CIDR", help="never suggest blocking this address")
    pr.add_argument("--host-scan", action="store_true", help="also inspect this machine")
    pr.add_argument("--advisories", metavar="PATH", help="OSV JSON file or folder")
    pr.add_argument("--integrity-db", metavar="FILE", help="snapshot to compare with")
    pr.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    pr.add_argument("--output", metavar="FILE", help="write the report here")
    pr.add_argument("--baseline", metavar="FILE", help="hide findings recorded earlier")
    pr.add_argument("--write-baseline", metavar="FILE", help="record the current findings and exit 0")
    pr.add_argument("--timeout", type=float, default=600.0, help="seconds per agent (default 600)")
    _change_options(pr)
    pr.set_defaults(func=_cmd_run)

    pd = sub.add_parser("dev", parents=[common], help="have the model-backed team implement a task")
    pd.add_argument("task")
    pd.add_argument("path", nargs="?", default=".")
    pd.add_argument("--allow-upload", action="store_true", help="agree to send project files to the API")
    pd.add_argument("--model", help="model id (or SENTINELD_MODEL)")
    pd.add_argument("--rounds", type=int, default=3)
    pd.add_argument("--max-calls", type=int, default=20)
    _change_options(pd)
    pd.set_defaults(func=_cmd_dev)


def _change_options(p) -> None:
    p.add_argument("--patch", metavar="FILE", help="write the changes as a patch")
    p.add_argument("--apply", action="store_true", help="write approved changes to the project")
    p.add_argument("--run-tests", action="store_true",
                   help="verify changes with pytest (runs the project's code; not a sandbox)")
    p.add_argument("--test-timeout", type=float, default=300.0)
