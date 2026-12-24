"""Development agents: review code quality, write fixes, review them, test them.

These are deterministic and offline. The model-backed team is in ``devteam``.
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, Tuple, Union

from ..signatures import Severity
from .base import SKIP_DIRS, Agent, AgentContext, AgentFinding, AgentOutput, Proposal, SourceFile
from .code_security import _SAFE_YAML, dotted, find_secrets, import_aliases, keyword, scan_python
from .orchestrator import is_suppressed
from .patching import UnsafePath, safe_target, write_proposals

M, L, I = Severity.MEDIUM, Severity.LOW, Severity.INFO
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)

# --------------------------------------------------------------------------- #
# Quality
# --------------------------------------------------------------------------- #


def own_nodes(function: ast.AST) -> List[ast.AST]:
    """Nodes of a function, without those of functions nested inside it."""
    out: List[ast.AST] = []
    todo = list(ast.iter_child_nodes(function))
    while todo:
        n = todo.pop()
        out.append(n)
        if not isinstance(n, _FUNCTIONS + (ast.Lambda, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(n))
    return out


def complexity(function: ast.AST) -> int:
    """McCabe complexity: one, plus one for each branch."""
    total = 1
    for n in own_nodes(function):
        if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.Assert)):
            total += 1
        elif isinstance(n, ast.BoolOp):
            total += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            total += 1 + len(n.ifs)
        elif type(n).__name__ == "match_case":
            total += 1
    return total


def mutable_defaults(function) -> List[Tuple[ast.arg, ast.expr]]:
    positional = getattr(function.args, "posonlyargs", []) + function.args.args
    pairs = list(zip(positional[len(positional) - len(function.args.defaults):], function.args.defaults))
    pairs += [(a, d) for a, d in zip(function.args.kwonlyargs, function.args.kw_defaults) if d is not None]
    return [(a, d) for a, d in pairs if isinstance(d, (ast.List, ast.Dict, ast.Set))
            or (isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id in ("list", "dict", "set"))]


def _is_literal_identity(node: ast.AST) -> bool:
    """``x is "a"``, but not ``x is None`` or ``x is True``."""
    return isinstance(node, ast.Compare) and any(
        isinstance(o, (ast.Is, ast.IsNot)) and isinstance(c, ast.Constant)
        and isinstance(c.value, (str, int, float, bytes)) and not isinstance(c.value, bool)
        for o, c in zip(node.ops, node.comparators))


def _check_function(n, max_complexity: int, max_lines: int, add) -> None:
    score = complexity(n)
    if score > max_complexity:
        add(n, "DEV-COMPLEX", M, f"{n.name}() has complexity {score} (limit {max_complexity}).",
            "Split it into smaller functions.")
    length = (n.end_lineno or n.lineno) - n.lineno + 1
    if length > max_lines:
        add(n, "DEV-LONG", L, f"{n.name}() is {length} lines long (limit {max_lines}).",
            "Split it into smaller functions.")
    for arg, _ in mutable_defaults(n):
        add(n, "DEV-MUTABLE-DEFAULT", M, f"{n.name}() shares the default of {arg.arg!r} between calls.",
            "Default to None and create the value inside.")


def scan_quality(source: SourceFile, max_complexity: int = 15, max_lines: int = 100) -> List[AgentFinding]:
    tree = source.tree
    if tree is None:
        return []          # python-security already reports the syntax error
    out: List[AgentFinding] = []

    def add(node, rule, sev, message, fix):
        out.append(AgentFinding(rule, sev, message, source.path, node.lineno,
                                source.line_at(node.lineno)[:160], fix))

    for n in ast.walk(tree):
        if isinstance(n, _FUNCTIONS):
            _check_function(n, max_complexity, max_lines, add)
        elif isinstance(n, ast.ExceptHandler) and n.type is None:
            add(n, "DEV-BARE-EXCEPT", M, "Bare except also catches KeyboardInterrupt and SystemExit.",
                "Catch a specific exception.")
        elif isinstance(n, ast.Assert) and isinstance(n.test, ast.Tuple) and n.test.elts:
            add(n, "DEV-ASSERT-TUPLE", M, "Assertion on a tuple is always true.", "Remove the parentheses.")
        elif _is_literal_identity(n):
            add(n, "DEV-IS-LITERAL", M, "'is' compares identity, not the value of a literal.", "Use == or !=.")
    out += _unused_imports(source, tree)
    return out


def _mentioned_names(tree: ast.Module) -> Set[str]:
    used: Set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            used.add(n.id)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 200:
            # Quoted annotations and __all__ mention names as text.
            used.update(re.findall(r"\w+", n.value))
    return used


def _reviewable_imports(source: SourceFile, tree: ast.Module) -> Iterator[Union[ast.Import, ast.ImportFrom]]:
    """Top-level imports, without ``__future__`` and those marked noqa."""
    for n in tree.body:
        if not isinstance(n, (ast.Import, ast.ImportFrom)) or getattr(n, "module", "") == "__future__":
            continue
        if not any("noqa" in line for line in source.lines[n.lineno - 1:n.end_lineno]):
            yield n


def _unused_imports(source: SourceFile, tree: ast.Module) -> List[AgentFinding]:
    if source.name == "__init__.py":
        return []
    mentioned = _mentioned_names(tree)
    out = []
    for n in _reviewable_imports(source, tree):
        for a in n.names:
            local = a.asname or a.name.split(".")[0]
            # "import x as x" is the convention for a deliberate re-export.
            if a.name != "*" and a.asname != a.name and local not in mentioned:
                out.append(AgentFinding("DEV-UNUSED-IMPORT", I, f"{local!r} is imported but never used.",
                                        source.path, n.lineno, f"import {local}", "Remove it."))
    return out


class QualityAgent(Agent):
    name = "code-reviewer"
    team = "dev"
    description = "Python bugs and maintainability: complexity, bare except, mutable defaults"

    def skip_reason(self, ctx):
        return None if ctx.python_files() else "no Python files"

    def run(self, ctx: AgentContext) -> AgentOutput:
        return AgentOutput([f for s in ctx.python_files() for f in scan_quality(s)])


def _untested(source: SourceFile, words: Set[str]) -> Optional[AgentFinding]:
    """A finding for the public names of *source* that are not among *words*."""
    if source.is_test or source.tree is None or source.name in ("setup.py", "__main__.py"):
        return None
    missing = [n for n in source.tree.body if isinstance(n, _FUNCTIONS + (ast.ClassDef,))
               and not n.name.startswith("_") and n.name not in words]
    if not missing:
        return None
    names = ", ".join(n.name for n in missing[:8]) + (" ..." if len(missing) > 8 else "")
    return AgentFinding("DEV-UNTESTED", L, f"{len(missing)} public name(s) not mentioned in any test: {names}",
                        source.path, missing[0].lineno, names, "Add tests for them.")


class TestGapAgent(Agent):
    name = "test-planner"
    team = "dev"
    description = "Public Python functions and classes that no test mentions"

    def skip_reason(self, ctx):
        return None if any(not f.is_test for f in ctx.python_files()) else "no Python files"

    def run(self, ctx: AgentContext) -> AgentOutput:
        tests = [f for f in ctx.python_files() if f.is_test]
        if not tests:
            return AgentOutput([AgentFinding("DEV-NO-TESTS", M, "The project has no Python tests.",
                                             fix="Start with the code that handles untrusted input.")])
        words: Set[str] = set()
        for t in tests:
            words.update(re.findall(r"\w+", t.text))
        found = (_untested(s, words) for s in ctx.python_files())
        return AgentOutput([f for f in found if f])


# --------------------------------------------------------------------------- #
# Fixing
# --------------------------------------------------------------------------- #

class _Editor:
    """Collects replacements given in ast coordinates (byte columns)."""

    def __init__(self, text: str):
        self._raw = text.encode("utf-8")
        self._starts = [0]
        for line in self._raw.split(b"\n"):
            self._starts.append(self._starts[-1] + len(line) + 1)
        self._edits: List[Tuple[int, int, bytes]] = []

    def at(self, line: int, col: int) -> int:
        return self._starts[line - 1] + col

    def span(self, node) -> Tuple[int, int]:
        return self.at(node.lineno, node.col_offset), self.at(node.end_lineno, node.end_col_offset)

    def get(self, start: int, end: int) -> bytes:
        return self._raw[start:end]

    def replace(self, start: int, end: int, new: str) -> None:
        self._edits.append((start, end, new.encode("utf-8")))

    def result(self) -> str:
        raw, limit = self._raw, len(self._raw) + 1
        for start, end, new in sorted(self._edits, reverse=True):
            if end <= limit:                # drop an edit that overlaps another
                raw = raw[:start] + new + raw[end:]
                limit = start
        return raw.decode("utf-8")


def fix_python(source: SourceFile, allowed) -> Tuple[str, List[str], Set[str]]:
    """Apply the mechanical fixes. *allowed(rule, line)* says which are wanted.
    Returns (new text, reasons, rules)."""
    tree = source.tree
    if tree is None or not source.editable:
        return source.text, [], set()
    ed = _Editor(source.text)
    aliases = import_aliases(tree)
    reasons: List[str] = []
    rules: Set[str] = set()

    def record(rule, line, what):
        rules.add(rule)
        reasons.append(f"line {line}: {what}")

    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            _fix_call(n, aliases, allowed, ed, record)
        elif isinstance(n, ast.ExceptHandler) and n.type is None and allowed("DEV-BARE-EXCEPT", n.lineno):
            _fix_bare_except(n, ed, record)
        elif isinstance(n, _FUNCTIONS) and allowed("DEV-MUTABLE-DEFAULT", n.lineno):
            _fix_defaults(n, source, ed, record)
    return ed.result(), reasons, rules


def _fix_call(call: ast.Call, aliases, allowed, ed: _Editor, record) -> None:
    name = dotted(call.func, aliases)
    if name in ("yaml.load", "yaml.load_all") and allowed("PY-YAML", call.lineno) \
            and isinstance(call.func, ast.Attribute):
        _fix_yaml(call, aliases, ed, record)
    elif name.startswith("requests.") and allowed("PY-TIMEOUT", call.lineno) and keyword(call, "timeout") is None:
        _fix_timeout(call, ed, record)


def _fix_bare_except(handler: ast.ExceptHandler, ed: _Editor, record) -> None:
    # "except: cleanup(); raise" is right to catch everything.
    if any(isinstance(x, ast.Raise) for x in ast.walk(handler)):
        return
    start = ed.at(handler.lineno, handler.col_offset)
    m = re.match(rb"except\s*:", ed.get(start, start + 40))
    if m:
        ed.replace(start, start + m.end(), "except Exception:")
        record("DEV-BARE-EXCEPT", handler.lineno, "bare except -> except Exception")


def _fix_yaml(call: ast.Call, aliases, ed: _Editor, record) -> None:
    assert isinstance(call.func, ast.Attribute)
    loader = keyword(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
    if loader is None:
        if any(k.arg is None for k in call.keywords):
            return
        end = ed.span(call.func)[1]
        ed.replace(end - len(call.func.attr), end, "safe_" + call.func.attr)
    elif isinstance(loader, ast.Attribute) and dotted(loader, aliases).rsplit(".", 1)[-1] not in _SAFE_YAML:
        end = ed.span(loader)[1]
        ed.replace(end - len(loader.attr.encode()), end, "SafeLoader")
    else:
        return
    record("PY-YAML", call.lineno, "yaml.load -> safe loader")


def _fix_timeout(call: ast.Call, ed: _Editor, record) -> None:
    if call.lineno != call.end_lineno or any(k.arg is None for k in call.keywords) \
            or any(isinstance(a, ast.GeneratorExp) for a in call.args):
        return
    end = ed.span(call)[1] - 1
    before = ed.get(ed.span(call.func)[1], end).rstrip()
    comma = "" if before.endswith(b"(") else " " if before.endswith(b",") else ", "
    ed.replace(end, end, f"{comma}timeout=30")
    record("PY-TIMEOUT", call.lineno, "added timeout=30")


def _is_docstring(statement: ast.stmt) -> bool:
    return (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant)
            and isinstance(statement.value.value, str))


def _is_empty_container(default: ast.expr) -> bool:
    """For one of :func:`mutable_defaults`: ``[]``, ``{}``, ``list()`` and the like."""
    if isinstance(default, ast.List):
        return not default.elts
    if isinstance(default, ast.Dict):
        return not default.keys
    return isinstance(default, ast.Call) and not default.args and not default.keywords


def _first_line(statement: ast.stmt) -> int:
    """Where the statement starts, counting its decorators."""
    decorators = getattr(statement, "decorator_list", None)
    return min(d.lineno for d in decorators) if decorators else statement.lineno


def _fix_defaults(function, source: SourceFile, ed: _Editor, record) -> None:
    code = function.body[1:] if _is_docstring(function.body[0]) else function.body
    if not code:
        return
    line = _first_line(code[0])
    start = ed.at(line, 0)
    indent = ed.get(start, ed.at(line, code[0].col_offset))
    if indent.strip():                          # body on the def line
        return
    pad, eol = indent.decode(), "\r\n" if source.lines[0].endswith("\r") else "\n"
    guards = ""
    for arg, default in mutable_defaults(function):
        if not _is_empty_container(default) or arg.annotation is not None:
            continue                            # None would not fit the annotation
        lo, hi = ed.span(default)
        guards += f"{pad}if {arg.arg} is None:{eol}{pad}    {arg.arg} = {ed.get(lo, hi).decode()}{eol}"
        ed.replace(lo, hi, "None")
        record("DEV-MUTABLE-DEFAULT", function.lineno, f"default of {arg.arg} is created per call")
    if guards:
        ed.replace(start, start, guards)


class FixerAgent(Agent):
    name = "fixer"
    team = "dev"
    description = "Writes patches for problems with one mechanical, well-understood fix"
    after = ("python-security", "code-reviewer")
    rules = ("PY-YAML", "PY-TIMEOUT", "DEV-BARE-EXCEPT", "DEV-MUTABLE-DEFAULT")

    def skip_reason(self, ctx):
        return None if ctx.python_files() else "no Python files"

    def run(self, ctx: AgentContext) -> AgentOutput:
        files = ctx.python_files()
        if set(self.after) <= ctx.results.keys():     # they already know which files matter
            wanted = {f.path for name in self.after for f in ctx.results[name].findings if f.rule in self.rules}
            files = [s for s in files if s.path in wanted]
        proposals = []
        for s in files:
            def allowed(rule, line, source=s):
                return not is_suppressed(AgentFinding(rule, L, "", source.path, line), ctx)
            after, reasons, rules = fix_python(s, allowed)
            if after != s.text:
                proposals.append(Proposal(s.path, s.text, after, reasons, tuple(sorted(rules))))
        return AgentOutput(proposals=proposals)


# --------------------------------------------------------------------------- #
# Reviewing
# --------------------------------------------------------------------------- #

def public_api(tree: ast.Module) -> Set[str]:
    """Public names with their parameter names, to spot an accidental API change."""
    out: Set[str] = set()

    def signature(prefix, f):
        a = f.args
        names = [x.arg for x in getattr(a, "posonlyargs", []) + a.args + a.kwonlyargs]
        out.add(f"{prefix}{f.name}({', '.join(names)})")

    for n in tree.body:
        if isinstance(n, _FUNCTIONS) and not n.name.startswith("_"):
            signature("", n)
        elif isinstance(n, ast.ClassDef) and not n.name.startswith("_"):
            out.add(n.name)
            for sub in n.body:
                if isinstance(sub, _FUNCTIONS) and (not sub.name.startswith("_") or sub.name == "__init__"):
                    signature(n.name + ".", sub)
    return out


def _risk(source: Optional[SourceFile]) -> "Counter[str]":
    if source is None:
        return Counter()
    found = find_secrets(source) + (scan_python(source) if source.is_python else [])
    return Counter(f.rule for f in found)


def review_change(root: Path, p: Proposal, keep_api: bool = True) -> List[str]:
    """Objections to a proposed change; an empty list means it is approved."""
    try:
        safe_target(root, p.path)
    except UnsafePath as exc:
        return [str(exc)]
    old = SourceFile(p.path, p.before) if p.before is not None else None
    new = SourceFile(p.path, p.after)
    if new.is_python and new.tree is None:
        err = new.syntax_error
        return [f"does not parse: {err.msg if err else ''} (line {err.lineno if err else '?'})"]
    problems = [f"introduces {rule} ({count} more)" for rule, count in (_risk(new) - _risk(old)).items()]
    if keep_api and old is not None and old.tree is not None and new.tree is not None and new.is_python:
        gone = public_api(old.tree) - public_api(new.tree)
        if gone:
            problems.append(f"changes public API: {', '.join(sorted(gone))}")
    return problems


class ReviewerAgent(Agent):
    name = "patch-reviewer"
    team = "dev"
    description = "Independently checks each patch: parses, adds no weakness, keeps the public API"
    after = ("fixer",)

    def skip_reason(self, ctx):
        return None if ctx.results.get("fixer") and ctx.results["fixer"].proposals else "no patches to review"

    def run(self, ctx: AgentContext) -> AgentOutput:
        approved, notes = [], []
        for p in ctx.results["fixer"].proposals:
            problems = review_change(ctx.root, p)
            before, after = SourceFile(p.path, p.before or ""), SourceFile(p.path, p.after)
            if not problems:
                old = Counter(f.rule for f in scan_python(before) + scan_quality(before))
                new = Counter(f.rule for f in scan_python(after) + scan_quality(after))
                problems = [f"does not reduce {r}" for r in p.rules if new[r] >= old[r]]
            if problems:
                notes.append(f"rejected the patch for {p.path}: {'; '.join(problems)}")
            else:
                approved.append(p)
        return AgentOutput(proposals=approved, notes=notes)


# --------------------------------------------------------------------------- #
# Testing
# --------------------------------------------------------------------------- #

_SENSITIVE_ENV = re.compile(r"(?i)key|token|secret|passw|credential|auth|cookie|_dsn|database_url|ssh_|aws_|proxy")


def run_pytest(root: Path, proposals: List[Proposal], timeout: float) -> Tuple[Optional[int], str]:
    """Run the suite in a temporary copy with *proposals* applied.

    Returns (exit code, or None on timeout; tail of the output). This runs the
    project's own code. The copy protects the files and the environment is
    stripped of credentials, but it is NOT a sandbox.
    """
    with tempfile.TemporaryDirectory(prefix="sentineld-") as tmp:
        copy = Path(tmp) / "project"
        shutil.copytree(root, copy, symlinks=True, ignore=shutil.ignore_patterns(*SKIP_DIRS))
        write_proposals(copy, proposals)
        env = {k: v for k, v in os.environ.items() if not _SENSITIVE_ENV.search(k)}
        env.update(HOME=tmp, PYTHONDONTWRITEBYTECODE="1",
                   PYTHONPATH=os.pathsep.join(filter(None, [str(copy), str(copy / "src"), env.get("PYTHONPATH")])))
        with open(Path(tmp) / "output", "w+b") as log:
            proc = subprocess.Popen([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
                                    cwd=copy, env=env, stdin=subprocess.DEVNULL, stdout=log,
                                    stderr=subprocess.STDOUT, start_new_session=True)
            code: Optional[int]
            try:
                code = proc.wait(timeout)
            except subprocess.TimeoutExpired:
                code = None
            finally:
                # Also reaches children the tests left behind.
                try:
                    if hasattr(os, "killpg"):
                        os.killpg(proc.pid, signal.SIGKILL)
                    else:
                        proc.kill()
                except (ProcessLookupError, PermissionError):
                    pass
                proc.wait()
            size = log.seek(0, os.SEEK_END)
            log.seek(max(0, size - 6000))
            return code, log.read().decode("utf-8", "replace")


class TestRunnerAgent(Agent):
    name = "test-runner"
    team = "dev"
    description = "Runs pytest before and after the patches; drops them if they break it"
    after = ("patch-reviewer",)

    def skip_reason(self, ctx):
        return None if ctx.run_tests else "not requested (--run-tests; it executes project code)"

    def run(self, ctx: AgentContext) -> AgentOutput:
        reviewed = ctx.results.get("patch-reviewer")
        proposals = reviewed.proposals if reviewed else []
        before, log = run_pytest(ctx.root, [], ctx.test_timeout)
        data: Dict[str, object] = {"before": before}
        if before != 0:
            why = {None: "timed out", 5: "found no tests"}.get(before, f"failed (exit {before})")
            missing = "No module named pytest" in log
            return AgentOutput(
                [AgentFinding("DEV-TESTS-FAIL", M, "pytest is not installed." if missing else f"The test suite {why}.",
                              evidence=log.strip()[-300:])],
                [], ["patches were withheld: without a passing test run they cannot be verified"] if proposals else [],
                data)
        if not proposals:
            return AgentOutput(notes=["test suite passes"], data=data)
        after, log = run_pytest(ctx.root, proposals, ctx.test_timeout)
        data["after"] = after
        if after != 0:
            return AgentOutput(notes=["patches were withheld: the test suite passes without them and fails with them",
                                      log.strip()[-300:]], data=data)
        return AgentOutput(proposals=proposals, notes=["test suite passes with and without the patches"], data=data)
