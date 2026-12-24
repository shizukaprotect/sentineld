"""Unified diffs, and writing approved changes back to disk safely."""

from __future__ import annotations

import difflib
import os
import tempfile
from pathlib import Path, PurePosixPath
from typing import Iterable, List, Optional, Tuple

from .base import Proposal


class UnsafePath(ValueError):
    """A path that would escape the project, or touch something protected."""


def safe_target(root: Path, rel: str) -> Path:
    """Resolve *rel* under *root*, refusing escapes and symlinked components."""
    try:
        rel.encode("utf-8")
    except UnicodeEncodeError:
        raise UnsafePath(f"refusing path {rel!r}: not valid Unicode") from None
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


def write_output(path: str, text: str, root: Optional[Path] = None) -> None:
    """Write a report or patch to *path*, refusing to go through a symbolic link.

    The scanned project may contain a link named like the output file; following
    it would overwrite a file of the user with text the project controls. Links
    above the project and the current folder are the user's own and are fine.
    """
    full = Path(os.path.abspath(path))
    parts = [full]
    for base in [Path.cwd()] + ([root, Path(os.path.abspath(root))] if root else []):
        if base in full.parents:
            parts += [p for p in full.parents if base in p.parents]
    if not str(full).startswith(("/dev/", "/proc/")):
        for part in parts:
            if part.is_symlink():
                raise UnsafePath(f"refusing to write through the symbolic link {part}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if not str(full).startswith(("/dev/", "/proc/")):
        flags |= getattr(os, "O_NOFOLLOW", 0)       # in case it appeared just now
    # newline="" keeps CRLF inside a patch exactly as it is
    with os.fdopen(os.open(full, flags, 0o666), "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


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
        end = "\t" if " " in p.path else ""       # how git marks the end of a name with spaces
        for line in difflib.unified_diff(
            _lines(p.before or ""), _lines(p.after),
            "/dev/null" if new else f"a/{p.path}{end}", f"b/{p.path}{end}",
        ):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def _check_target(root: Path, p: Proposal) -> Path:
    target = safe_target(root, p.path)
    if p.before is None:
        if os.path.lexists(target):
            raise UnsafePath(f"{p.path} already exists")
    elif not target.is_file() or target.read_bytes() != p.before.encode("utf-8"):
        raise UnsafePath(f"{p.path} changed on disk since it was read")
    return target


def _replace(target: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".sentineld-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, target.stat().st_mode & 0o777 if target.exists() else 0o644)
        os.replace(tmp, target)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_proposals(root: Path, proposals: Iterable[Proposal]) -> List[str]:
    """Write proposals under *root*. All are checked before the first is written,
    each again just before its own turn, and a failure undoes the earlier ones."""
    planned = [(p, p.after.encode("utf-8")) for p in proposals]
    for p, _ in planned:
        _check_target(root, p)
    done: List[Tuple[Path, Proposal]] = []
    folders: List[Path] = []
    try:
        for p, data in planned:
            target = _check_target(root, p)
            parent = target.parent
            while not parent.exists():
                folders.append(parent)
                parent = parent.parent
            target.parent.mkdir(parents=True, exist_ok=True)
            _replace(target, data)
            done.append((target, p))
    except BaseException:
        for target, p in reversed(done):
            if p.before is None:
                target.unlink()
            else:
                _replace(target, p.before.encode("utf-8"))
        for folder in sorted(set(folders), key=lambda f: -len(f.parts)):
            if folder.is_dir() and not any(folder.iterdir()):
                folder.rmdir()
        raise
    return [p.path for p, _ in planned]
