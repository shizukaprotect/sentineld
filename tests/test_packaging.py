"""What a release is made of, and running the package as a module."""

import importlib.util
import io
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_release", ROOT / "scripts" / "check-release.py")
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)


def test_the_package_runs_as_a_module():
    def run(*args):
        return subprocess.run([sys.executable, "-m", "sentineld", *args], cwd=str(ROOT), stdout=subprocess.PIPE,
                              universal_newlines=True, timeout=60)
    assert run("--version").stdout.startswith("sentineld ")
    assert run("scan", "GET", "/").returncode == 0
    found = run("scan", "GET", "/?id=1' OR '1'='1")
    assert found.returncode == 1 and "sqli" in found.stdout


def test_this_checkout_names_one_version():
    version, problems = check.version_problems(ROOT)
    assert not problems
    assert check.version_problems(ROOT, f"v{version}")[1] == []


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "src"
    (root / "sentineld" / "agents").mkdir(parents=True)
    (root / "pyproject.toml").write_text('[project]\nname = "sentineld"\nversion = "2.0.1"\n')
    (root / "sentineld" / "__init__.py").write_text('__version__ = "2.0.1"\n')
    (root / "sentineld" / "panel.html").write_text("<p>panel</p>\n")
    (root / "sentineld" / "agents" / "__init__.py").write_text("")
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## 2.0.1\n\n## 2.0.0\n")
    return root


@pytest.mark.parametrize("name, old, new, tag, message", [
    ("sentineld/__init__.py", "2.0.1", "2.0.0", "v2.0.1", "__version__ is 2.0.0"),
    ("pyproject.toml", "2.0.1", "2.0.1rc1", None, "is not X.Y.Z"),
    ("CHANGELOG.md", "## 2.0.1", "## Unreleased", "v2.0.1", "no section for 2.0.1"),
    ("CHANGELOG.md", "", "", "2.0.1", "the tag is '2.0.1'"),
    ("CHANGELOG.md", "", "", "v2.0.0", "the tag is 'v2.0.0'"),
    ("CHANGELOG.md", "", "", "", "the tag is ''"),
])
def test_versions_that_disagree_stop_a_release(project, capsys, name, old, new, tag, message):
    path = project / name
    path.write_text(path.read_text().replace(old, new))
    assert check.main(["--tag", tag] if tag is not None else [], project) == 1
    assert message in capsys.readouterr().err


def _pack(project, dist, leave_out=()):
    files = {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*") if p.is_file()}
    files = {n: c for n, c in files.items() if n not in leave_out}
    dist.mkdir(exist_ok=True)
    with zipfile.ZipFile(dist / "sentineld-2.0.1-py3-none-any.whl", "w") as z:
        for name, content in {**files, "sentineld-2.0.1.dist-info/licenses/LICENSE": b"MIT"}.items():
            z.writestr(name, content)
    with tarfile.open(dist / "sentineld-2.0.1.tar.gz", "w:gz") as t:
        for name, content in {**files, "LICENSE": b"MIT"}.items():
            info = tarfile.TarInfo(f"sentineld-2.0.1/{name}")
            info.size = len(content)
            t.addfile(info, io.BytesIO(content))


def test_built_files_must_be_complete(project, tmp_path, capsys):
    dist = tmp_path / "dist"
    _pack(project, dist)
    assert check.main(["--tag", "v2.0.1", str(dist)], project) == 0
    _pack(project, dist, leave_out={"sentineld/panel.html"})
    assert check.main([str(dist)], project) == 1
    assert capsys.readouterr().err.count("sentineld/panel.html is missing") == 2
    (dist / "stray.txt").write_text("")
    assert check.main([str(dist)], project) == 1
    assert "stray.txt" in capsys.readouterr().err
