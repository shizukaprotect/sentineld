"""Shared types for the agent team: findings, proposals, context, the Agent base."""

from __future__ import annotations

import ast
import hashlib
import os
import threading
import warnings
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..signatures import Severity

MAX_FILE_BYTES = 1_000_000
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv", ".tox",
    ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "build", "dist", "vendor",
    ".idea", ".vscode", "site-packages",
})
CODE_SUFFIXES = (".py", ".pyw", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte",
                 ".php", ".phtml", ".inc", ".sh", ".bash")


@dataclass
class AgentFinding:
    """One problem reported by an agent."""

    rule: str                 # stable id, e.g. "PY-SQLI"
    severity: Severity
    message: str
    path: str = ""            # relative to the scanned root, "/"-separated
    line: int = 0             # 1-based; 0 when there is no line
    evidence: str = ""        # never contains a full secret
    fix: str = ""             # what to do about it
    cwe: str = ""
    agent: str = ""           # filled in by the orchestrator

    @property
    def fingerprint(self) -> str:
        """Identity that survives the code moving to another line."""
        body = "\0".join((self.rule, self.path, " ".join(self.evidence.split()) or self.message))
        return hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent": self.agent, "rule": self.rule, "severity": self.severity.name,
            "message": self.message, "path": self.path, "line": self.line,
            "evidence": self.evidence, "fix": self.fix, "cwe": self.cwe,
            "fingerprint": self.fingerprint,
        }


@dataclass
class Proposal:
    """A change to one file. Agents only propose; nothing is written by them."""

    path: str
    before: Optional[str]     # None for a new file
    after: str
    reasons: List[str] = field(default_factory=list)
    rules: Tuple[str, ...] = ()


@dataclass
class AgentOutput:
    findings: List[AgentFinding] = field(default_factory=list)
    proposals: List[Proposal] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)


class _TreeCache:
    """Recently used syntax trees. A tree takes far more memory than its source,
    so keeping one per file would exhaust memory on a large project."""

    def __init__(self, max_chars: int = 3_000_000):
        self._max = max_chars
        self._used = 0
        self._entries: "OrderedDict[SourceFile, Tuple[Optional[ast.Module], Optional[SyntaxError]]]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, source: "SourceFile") -> Tuple[Optional[ast.Module], Optional[SyntaxError]]:
        with self._lock:
            if source in self._entries:
                self._entries.move_to_end(source)
                return self._entries[source]
            entry = self._entries[source] = self._parse(source.text)
            self._used += len(source.text)
            while self._used > self._max and len(self._entries) > 1:
                old, _ = self._entries.popitem(last=False)
                self._used -= len(old.text)
            return entry

    @staticmethod
    def _parse(text: str) -> Tuple[Optional[ast.Module], Optional[SyntaxError]]:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")      # bad escapes in scanned code
                return ast.parse(text), None
        except SyntaxError as exc:
            return None, exc
        except (ValueError, RecursionError, MemoryError) as exc:
            return None, SyntaxError(str(exc) or type(exc).__name__)


_TREES = _TreeCache()


class SourceFile:
    """A text file in the scanned tree."""

    def __init__(self, path: str, text: str, editable: bool = True):
        self.path = path
        self.text = text
        self.editable = editable      # False if it would not round-trip exactly
        self.lines = text.split("\n")

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    @property
    def is_python(self) -> bool:
        return self.path.endswith((".py", ".pyw"))

    @property
    def is_test(self) -> bool:
        parts = self.path.split("/")
        return (any(p in ("tests", "test", "__tests__") for p in parts[:-1])
                or self.name.startswith("test_")
                or self.name.rsplit(".", 1)[0].endswith(("_test", ".test", ".spec"))
                or self.name == "conftest.py")

    @property
    def tree(self) -> Optional[ast.Module]:
        return _TREES.get(self)[0]

    @property
    def syntax_error(self) -> Optional[SyntaxError]:
        return _TREES.get(self)[1]

    def line_at(self, number: int) -> str:
        return self.lines[number - 1].strip() if 0 < number <= len(self.lines) else ""


def _is_virtualenv(folder: Path) -> bool:
    # pyvenv.cfg alone is not enough: planted in src/, it would hide src/.
    return (folder / "pyvenv.cfg").is_file() and any(
        os.path.lexists(folder / p) for p in ("bin/python", "Scripts/python.exe"))


def _worth_scanning(folder: Path, virtualenvs: List[str]) -> bool:
    if folder.name in SKIP_DIRS or folder.name.endswith(".egg-info") or folder.is_symlink():
        return False
    try:
        if not _is_virtualenv(folder):
            return True
    except OSError:
        return True         # os.walk reports it as unreadable
    virtualenvs.append(folder.name)
    return False


def _decode(rel: str, raw: bytes) -> SourceFile:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return SourceFile(rel, raw.decode("utf-16", "replace"), editable=False)
    bom = raw.startswith(b"\xef\xbb\xbf")
    body = raw[3:] if bom else raw
    try:
        return SourceFile(rel, body.decode("utf-8"), editable=not bom)
    except UnicodeDecodeError:
        return SourceFile(rel, body.decode("utf-8", "replace"), editable=False)


def _load_notes(oversized: List[str], unreadable: int, virtualenvs: List[str]) -> List[str]:
    notes = []
    if virtualenvs:
        notes.append(f"skipped as virtual environments: {', '.join(virtualenvs[:5])}")
    if oversized:
        shown = ", ".join(oversized[:5]) + (" ..." if len(oversized) > 5 else "")
        notes.append(f"{len(oversized)} file(s) over {MAX_FILE_BYTES} bytes were not scanned: {shown}")
    if unreadable:
        notes.append(f"{unreadable} file(s) or folder(s) could not be read")
    return notes


def load_tree(root: Path) -> Tuple[List[SourceFile], List[str]]:
    """Read every text file under *root*. Symlinks are never followed, so a
    hostile repository cannot point a scan at files outside itself."""
    files: List[SourceFile] = []
    oversized: List[str] = []
    virtualenvs: List[str] = []
    denied: List[OSError] = []
    unreadable = links = 0
    for folder, dirs, names in os.walk(root, followlinks=False, onerror=denied.append):
        here = Path(folder)
        dirs[:] = sorted(d for d in dirs if _worth_scanning(here / d, virtualenvs))
        for name in sorted(names):
            full = here / name
            rel = full.relative_to(root).as_posix()
            try:
                if full.is_symlink():
                    links += rel.endswith(CODE_SUFFIXES)
                    continue
                if not full.is_file():
                    continue
                with open(full, "rb") as fh:
                    raw = fh.read(MAX_FILE_BYTES + 1)
            except OSError:
                unreadable += 1
                continue
            if b"\0" in raw[:8192] and not rel.endswith(CODE_SUFFIXES) and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                continue            # binary; a NUL byte does not stop Node or PHP from running code
            if len(raw) > MAX_FILE_BYTES:
                oversized.append(rel)
                continue
            files.append(_decode(rel, raw))
    notes = _load_notes(oversized, unreadable + len(denied), virtualenvs)
    if links:
        notes.append(f"{links} symbolic link(s) to code were not followed")
    return files, notes


@dataclass
class AgentContext:
    """Everything an agent may look at. Results of agents listed in ``after``
    are available in :attr:`results` by the time an agent runs."""

    root: Path
    files: List[SourceFile] = field(default_factory=list)
    load_notes: List[str] = field(default_factory=list)
    logs: Sequence[str] = ()
    scan_host: bool = False
    run_tests: bool = False
    test_timeout: float = 300.0
    integrity_db: Optional[Path] = None
    advisories: Optional[Path] = None
    allow_ips: Sequence[str] = ()
    results: Dict[str, AgentOutput] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._by_path = {f.path: f for f in self.files}

    @classmethod
    def for_path(cls, root, **options) -> "AgentContext":
        base = Path(root).resolve()
        if not base.is_dir():
            raise NotADirectoryError(f"not a directory: {root}")
        files, notes = load_tree(base)
        return cls(root=base, files=files, load_notes=notes, **options)

    def python_files(self) -> List[SourceFile]:
        return [f for f in self.files if f.is_python]

    def file(self, path: str) -> Optional[SourceFile]:
        return self._by_path.get(path)


class Agent:
    """Base class. Subclasses set the attributes and implement :meth:`run`."""

    name = ""
    team = ""                       # "security" or "dev"
    description = ""
    after: Tuple[str, ...] = ()     # agents that must finish first, if selected

    def skip_reason(self, ctx: AgentContext) -> Optional[str]:
        """Why this agent has nothing to do in *ctx*, or None to run it."""
        return None

    def run(self, ctx: AgentContext) -> AgentOutput:
        raise NotImplementedError
