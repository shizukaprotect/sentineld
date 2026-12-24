"""Build the project site with its in-browser demo: python scripts/build-site.py --out _site

Downloads one pinned, checksummed file (Pyodide, Python for the browser) unless
--pyodide names a copy. The finished site loads nothing from anywhere else.
"""

import argparse
import hashlib
import io
import re
import shutil
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "314.0.8"
URL = f"https://github.com/pyodide/pyodide/releases/download/{VERSION}/pyodide-core-{VERSION}.tar.bz2"
SHA256 = "ff3e5f9d9bc8e98ff30b99515535fc24d375994f47a978c61975d653e162ca37"
RUNTIME = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json")
_TEXT = re.compile(r"\[\[(.*?)\|\|(.*?)\]\]", re.DOTALL)


def translate(template: str, language: int) -> str:
    """Pick one side of every ``[[English||Türkçe]]``."""
    return _TEXT.sub(lambda m: m[language + 1], template.replace("[[English||Türkçe]] is", "This page is"))


def runtime(archive: bytes, out: Path) -> None:
    if hashlib.sha256(archive).hexdigest() != SHA256:
        raise SystemExit("the Pyodide archive does not have the expected checksum")
    out.mkdir()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:bz2") as tar:
        for name in RUNTIME:        # by name, so nothing else in the archive is written
            member = tar.extractfile(f"pyodide/{name}")
            assert member is not None
            (out / name).write_bytes(member.read())


def package(out: Path) -> None:
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted((ROOT / "sentineld").rglob("*.py")):
            z.writestr(zipfile.ZipInfo(path.relative_to(ROOT).as_posix(), (2026, 1, 1, 0, 0, 0)), path.read_bytes(),
                       zipfile.ZIP_DEFLATED)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, default=ROOT / "_site")
    p.add_argument("--pyodide", type=Path, help="a downloaded pyodide-core archive")
    args = p.parse_args()
    if args.out.exists():
        shutil.rmtree(args.out)
    (args.out / "tr").mkdir(parents=True)

    template = (ROOT / "site/index.html").read_text(encoding="utf-8")
    (args.out / "index.html").write_text(translate(template, 0), encoding="utf-8")
    (args.out / "tr/index.html").write_text(translate(template, 1), encoding="utf-8")
    for name in ("app.js", "worker.js", "demo.py", "style.css", "dmsans.woff", "OFL-DMSans.txt", "shizu.jpg", "icon.png"):
        shutil.copy(ROOT / "site" / name, args.out / name)
    for name in ("hero.jpg", "hero-tr.jpg"):
        shutil.copy(ROOT / "docs/assets/readme" / name, args.out / name)
    package(args.out / "sentineld.zip")
    if args.pyodide:
        archive = args.pyodide.read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=120) as response:
            archive = response.read()
    runtime(archive, args.out / "pyodide")
    print(f"built {args.out}")


if __name__ == "__main__":
    main()
