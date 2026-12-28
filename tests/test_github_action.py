"""The script behind action.yml, run as the runner runs it."""

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from sentineld.agents.orchestrator import AgentRun, TeamReport

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "github_action.py"
WEAK = "import os\nos.system(input())\neval(input())\n"


class Runner:
    def __init__(self, base):
        self.workspace, self.temp = base / "work space", base / "temp"
        self.workspace.mkdir()
        self.temp.mkdir()

    def write(self, name, text):
        path = self.workspace / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def run(self, **inputs):
        files = {name: self.temp / name for name in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
        for path in files.values():
            path.write_text("")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "SENTINELD_"))}
        env.update({name: str(path) for name, path in files.items()}, GITHUB_WORKSPACE=str(self.workspace),
                   RUNNER_TEMP=str(self.temp), **{f"SENTINELD_{k}": v for k, v in inputs.items()})
        done = subprocess.run([sys.executable, "-I", str(SCRIPT)], cwd=str(self.workspace), env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        assert not done.stderr, done.stderr.decode()
        self.summary = files["GITHUB_STEP_SUMMARY"].read_text(encoding="utf-8")
        self.outputs = dict(line.split("=", 1) for line in files["GITHUB_OUTPUT"].read_text("utf-8").splitlines())
        self.log = done.stdout.decode("utf-8")
        return done.returncode

    def uris(self):
        data = json.loads(Path(self.outputs["sarif-file"]).read_text(encoding="utf-8"))
        places = [r["locations"][0]["physicalLocation"] for r in data["runs"][0]["results"]]
        assert all(p["region"]["startLine"] >= 1 for p in places)
        return {p["artifactLocation"]["uri"] for p in places}


@pytest.fixture
def runner(tmp_path):
    return Runner(tmp_path)


def test_a_clean_project_passes(runner):
    runner.write("a.py", "print('hello')\n")
    assert runner.run() == 0
    assert runner.outputs["findings"] == "0" and runner.uris() == set()
    assert runner.summary.startswith("# sentineld report")


def test_findings_fail_the_step_and_are_reported(runner):
    runner.write("a.py", WEAK)
    assert runner.run() == 1
    assert int(runner.outputs["findings"]) >= 1 and runner.uris() == {"a.py"}
    assert "PY-EVAL" in runner.summary and "::error title=sentineld::" in runner.log
    assert runner.run(FAIL_ON="CRITICAL", MIN_SEVERITY="critical") == 0
    assert runner.run(FAIL_ON="never") == 0
    assert int(runner.outputs["findings"]) >= 1


def test_paths_start_at_the_top_of_the_repository(runner):
    folder = "checkout/my app; $(touch x) 'y' & z"
    runner.write(f"{folder}/a.py", WEAK)
    assert runner.run(PATH=folder) == 1
    assert runner.uris() == {"checkout/my%20app%3B%20%24%28touch%20x%29%20%27y%27%20%26%20z/a.py"}
    (runner.workspace / "checkout" / ".git").mkdir()
    runner.run(PATH=folder)
    assert runner.uris() == {"my%20app%3B%20%24%28touch%20x%29%20%27y%27%20%26%20z/a.py"}
    assert not list(runner.workspace.rglob("x"))


@pytest.mark.parametrize("inputs, message", [
    ({"FAIL_ON": "hihg"}, "'hihg' is not one of"),
    ({"FAIL_ON": "LOW"}, "must not be below"),
    ({"TEAM": "x\n::warning::y"}, "is not security, dev or all"),
    ({"PATH": ".."}, "leads out of the workspace"),
    ({"PATH": "missing"}, "not a directory"),
    ({"BASELINE": "a.py"}, "error"),
    ({"SARIF": "a\nfindings=0"}, "control characters"),
])
def test_a_wrong_input_never_passes(runner, inputs, message):
    runner.write("a.py", "x = 1\n")
    assert runner.run(**inputs) == 2
    assert message in runner.log and runner.outputs == {}
    assert len(runner.log.splitlines()) == 1


def test_a_baseline_hides_what_was_known(runner):
    runner.write("a.py", WEAK)
    base = runner.temp / "base.json"
    subprocess.run([sys.executable, "-m", "sentineld.cli", "agents", "run", str(runner.workspace), "--team", "security",
                    "--write-baseline", str(base)], cwd=str(ROOT), check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    assert runner.run(BASELINE=str(base)) == 0
    assert runner.outputs["findings"] == "0"


def test_a_report_that_came_with_the_project_is_not_kept(runner):
    runner.write("out.sarif", "planted")
    assert runner.run(SARIF="out.sarif", FAIL_ON="nonsense") == 2
    assert runner.outputs == {}         # nothing to upload
    assert runner.run(SARIF="out.sarif") == 0
    assert "planted" not in (runner.workspace / "out.sarif").read_text()


@pytest.mark.skipif(os.name == "nt", reason="needs symbolic links and odd file names")
def test_hostile_links_and_names(runner):
    victim = runner.temp / "victim"
    victim.write_text("keep")
    (runner.workspace / "out.sarif").symlink_to(victim)
    (runner.workspace / "outside").symlink_to(runner.temp)
    assert runner.run(SARIF="out.sarif") == 2 and victim.read_text() == "keep"
    assert runner.run(PATH="outside") == 2
    # A module of the project must not be imported by the scan, nor its file names obeyed by the runner.
    runner.write("json.py", "raise SystemExit('planted')\n")
    runner.write("::add-mask::x\n::error::y.py", WEAK)
    assert runner.run() == 1
    before, text, after = re.split(r"::(?:stop-commands::)?[0-9a-f]{32}(?:::)?\n", runner.log)
    assert before == "" and "add-mask" in text
    assert after.startswith("::error title=sentineld::") and len(after.splitlines()) == 1


def test_an_unfinished_scan_fails_even_with_fail_on_never(capsys):
    spec = importlib.util.spec_from_file_location("github_action", SCRIPT)
    action = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(action)
    report = TeamReport(root=".", runs=[AgentRun("secrets", "security", "timeout")])
    assert action.verdict(report, None) == 2
    assert "not finished: secrets" in capsys.readouterr().out


def test_the_summary_stays_below_githubs_limit(runner):
    for i in range(3):
        runner.write(f"{'d' * 60}{i}.py", WEAK * 3000)
    assert runner.run() == 1
    assert 500_000 < len(runner.summary.encode()) < 1_000_000
    assert runner.summary.rstrip().endswith("the SARIF file has all findings.")


def test_the_action_pastes_no_expression_into_a_script():
    yaml = pytest.importorskip("yaml")
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    steps = action["runs"]["steps"]
    assert not any("${{" in step.get("run", "") for step in steps)
    assert all(re.search(r"@[0-9a-f]{40}$", step["uses"]) for step in steps if "uses" in step)
    passed = {v for step in steps for v in step.get("env", {}).values()}
    assert {f"${{{{ inputs.{name} }}}}" for name in action["inputs"]} <= passed
