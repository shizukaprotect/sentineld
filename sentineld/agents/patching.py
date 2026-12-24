"""Unified diffs, and writing approved changes back to disk safely."""

from __future__ import annotations

import difflib
import os
import tempfile
from pathlib import Path, PurePosixPath
from typing import Iterable, List

from .base import Proposal


class UnsafePath(ValueError):
    """A path that would escape the project, or touch something protected."""


def safe_target(root: Path, rel: str) -> Path:
    """Resolve *rel* under *root*, refusing escapes and symlinked components."""
    pure = PurePosixPath(rel)
    if (not rel or pure.is_absolute() or "\\" in rel or ":" in rel
            or any(ord(c) < 32 for c in rel) or any(p in ("..", ".git") for p in pure.parts)):
        raise UnsafePath(f"refusing path {rel!r}")
    current = root
    for part in pure.parts:
        current = current / part
        if current.is_symlink():
            raise UnsafePath(f"refusing symlinked path {rel!r}")
    return current


def _lines(text: str) -> List[str]:
    # str.splitlines() also breaks on form feeds and U+2028, which git does not.
    parts = text.split("\n")
    out = [p + "\n" for p in parts[:-1]]
    return out + [parts[-1]] if parts[-1] else out


def unified_diff(proposals: Iterable[Proposal]) -> str:
    """A patch that ``git apply`` and ``patch -p1`` accept."""
    out: List[str] = []
    for p in proposals:
        if p.before == p.after:
            continue
        new = p.before is None
        out.append(f"diff --git a/{p.path} b/{p.path}\n")
        if new:
            out.append("new file mode 100644\n")
        for line in difflib.unified_diff(
            _lines(p.before or ""), _lines(p.after),
            "/dev/null" if new else f"a/{p.path}", f"b/{p.path}",
        ):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def write_proposals(root: Path, proposals: Iterable[Proposal]) -> List[str]:
    """Write proposals under *root*. Every one is validated before any is written."""
    planned = []
    for p in proposals:
        target = safe_target(root, p.path)
        if p.before is None:
            if target.exists():
                raise UnsafePath(f"{p.path} already exists")
        elif target.read_bytes() != p.before.encode("utf-8"):
            raise UnsafePath(f"{p.path} changed on disk since it was read")
        planned.append((target, p))
    for target, p in planned:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".sentineld-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(p.after.encode("utf-8"))
            os.chmod(tmp, target.stat().st_mode & 0o777 if target.exists() else 0o644)
            os.replace(tmp, target)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
    return [p.path for _, p in planned]
