"""Check a release before it is published.

    python scripts/check-release.py [--tag v1.2.3] [DIST_FOLDER]

The tag, pyproject.toml, sentineld.__version__ and the changelog must name the same version.
With a folder, it must hold exactly one wheel and one sdist of that version, and both must
contain every file of the package, unchanged.
"""

import argparse
import re
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _find(pattern, name, root):
    m = re.search(pattern, (root / name).read_text(encoding="utf-8"), re.M)
    return m[1] if m else "nothing"


def version_problems(root, tag=None):
    """The version of pyproject.toml, and what does not agree with it."""
    version = _find(r'^version = "([^"]+)"$', "pyproject.toml", root)
    problems = []
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        problems.append(f"pyproject.toml: version {version!r} is not X.Y.Z")
    in_code = _find(r'^__version__ = "([^"]+)"$', "sentineld/__init__.py", root)
    if in_code != version:
        problems.append(f"sentineld.__version__ is {in_code}, pyproject.toml has {version}")
    if tag is not None:
        if tag != f"v{version}":
            problems.append(f"the tag is {tag!r}, pyproject.toml has {version}")
        if not re.search(rf"^## {re.escape(version)}$", (root / "CHANGELOG.md").read_text(encoding="utf-8"), re.M):
            problems.append(f"CHANGELOG.md has no section for {version}")
    return version, problems


def package_files(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted((root / "sentineld").rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts}


def _wheel(path):
    with zipfile.ZipFile(path) as z:
        return {n: z.read(n) for n in z.namelist()}


def _sdist(path):
    with tarfile.open(path) as t:
        return {m.name.split("/", 1)[1]: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}


def dist_problems(root, dist, version):
    found = {p.name for p in dist.iterdir()}
    wanted = {f"sentineld-{version}-py3-none-any.whl": _wheel, f"sentineld-{version}.tar.gz": _sdist}
    if found != set(wanted):
        return [f"expected {', '.join(sorted(wanted))}, found {', '.join(sorted(found)) or 'nothing'}"]
    problems = []
    for name, read in wanted.items():
        packed = read(dist / name)
        for path, content in package_files(root).items():
            if packed.get(path) != content:
                problems.append(f"{name}: {path} is {'different' if path in packed else 'missing'}")
        if not any(Path(path).name == "LICENSE" for path in packed):
            problems.append(f"{name}: LICENSE is missing")
    return problems


def main(argv=None, root=ROOT):
    p = argparse.ArgumentParser(description="Check a release before it is published.")
    p.add_argument("--tag")
    p.add_argument("dist", nargs="?", type=Path)
    args = p.parse_args(argv)
    version, problems = version_problems(root, args.tag)
    if args.dist and not problems:
        problems = dist_problems(root, args.dist, version)
    for problem in problems:
        print(f"check-release: {problem}", file=sys.stderr)
    if not problems:
        print(f"sentineld {version}: ready")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
