import json
import os
import subprocess
import textwrap
import time

import pytest

from sentineld.agents import (Agent, AgentContext, AgentFinding, AgentOutput, Orchestrator, Proposal,
                              run_team, unified_diff, write_proposals)
from sentineld.agents.base import SourceFile
from sentineld.agents.code_security import find_secrets, scan_python
from sentineld.agents.development import complexity, fix_python, review_change, scan_quality
from sentineld.agents.infra_security import _affected, _one_edit
from sentineld.agents.patching import UnsafePath, safe_target
from sentineld.agents.reporting import as_sarif, as_text, printable
from sentineld.cli import main
from sentineld.signatures import Severity

# Assembled so that no scanner, ours included, mistakes this file for a leak.
AWS = "AKIA" + "QWERTYUIOPASDFGH"
GITHUB = "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"


def put(root, **files):
    for name, text in files.items():
        write(root, name, text)
    return root


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(textwrap.dedent(text).encode())
    return path


def rules(findings):
    return {f.rule for f in findings}


def py(code):
    return rules(scan_python(SourceFile("a.py", textwrap.dedent(code))))


# -- code security ---------------------------------------------------------- #

@pytest.mark.parametrize("code, rule", [
    ("eval(x)", "PY-EVAL"),
    ("import subprocess as sp\nsp.run('ls ' + x, shell=True)", "PY-SHELL"),
    ("from os import system\nsystem(f'rm {x}')", "PY-SHELL"),
    ("import pickle\npickle.loads(x)", "PY-DESERIALIZE"),
    ("import yaml\nyaml.load(x)", "PY-YAML"),
    ("import yaml\nyaml.load(x, Loader=yaml.Loader)", "PY-YAML"),
    ("import requests\nrequests.get(u, verify=False, timeout=1)", "PY-TLS"),
    ("import requests\nrequests.get(u)", "PY-TIMEOUT"),
    ("import hashlib\nhashlib.md5(x)", "PY-WEAKHASH"),
    ("import random\ntoken = str(random.random())", "PY-RANDOM"),
    ("import tempfile\ntempfile.mktemp()", "PY-MKTEMP"),
    ("import jinja2\njinja2.Environment()", "PY-AUTOESCAPE"),
    ("import jwt\njwt.decode(t, options={'verify_signature': False})", "PY-JWT"),
    ("app.run(debug=True)", "PY-DEBUG"),
    ("cur.execute(f'SELECT * FROM t WHERE id={x}')", "PY-SQLI"),
    ("cur.execute('SELECT * FROM t WHERE id=%s' % x)", "PY-SQLI"),
    ("def f(x):\n    q = 'DELETE FROM t WHERE id=' + x\n    cur.execute(q)", "PY-SQLI"),
    ("import tarfile\ntarfile.open(p).extractall('x')", "PY-TAR"),
    ("def broken(:", "PY-SYNTAX"),
])
def test_python_weaknesses(code, rule):
    assert rule in py(code)


@pytest.mark.parametrize("code", [
    "eval('1+1')", "model.eval()", "import ast\nast.literal_eval(x)",
    "import subprocess\nsubprocess.run(['ls', x])",
    "import yaml\nyaml.safe_load(x)\nyaml.load(x, Loader=yaml.SafeLoader)",
    "cur.execute('SELECT * FROM t WHERE id=%s', (x,))",
    "cur.execute('SELECT a ' + 'FROM t')",
    "import hashlib\nhashlib.md5(x, usedforsecurity=False)",
    "import random\ntoken = random.SystemRandom().random()",
    "import requests\nrequests.get(u, timeout=5)\nrequests.get(u, **kw)",
    "import zipfile\nzipfile.ZipFile(p).extractall()",
    "def a(x):\n    q = 'SELECT 1 FROM ' + x\ndef b(q):\n    cur.execute(q)",
])
def test_safe_python_is_clean(code):
    assert py(code) == set()


def test_secrets_are_found_and_never_printed(tmp_path):
    put(tmp_path, **{"a.py": f'K = "{AWS}"\nrun(f"x", token="{GITHUB}", shell=True)\n',
                     ".env": "DB_PASSWORD=Xk9$mQ2vLp7R\nAPI_TOKEN=Zt4nB8wYq1Lc6Vx\n",
                     "Dockerfile": "FROM a:1\nENV API_TOKEN=Zt4nB8wYq1Lc6Vx\nUSER app\n"})
    report = run_team(tmp_path)
    assert {"SEC-AWS-KEY", "SEC-GITHUB", "SEC-HARDCODED", "CFG-DOCKER-SECRET"} <= rules(report.findings)
    text = as_text(report) + json.dumps(as_sarif(report, "0"))
    assert not any(s in text for s in (AWS, GITHUB, "Zt4nB8wYq1Lc6Vx"))


@pytest.mark.parametrize("line", [
    'password = "changeme"', 'token = "your_token_here"', 'secret = "${SECRET_FROM_ENV}"',
    'password_label = "Enter your password"', 'tokentype = "do_special"', 'x = "http://user:password@host/"',
    'H = "-----BEGIN PRIVATE KEY-----"', 'url = "postgres://user:${PASS}@db/x"'])
def test_placeholders_are_not_secrets(line):
    assert find_secrets(SourceFile("a.py", line)) == []


def test_private_key_block():
    text = "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEpAIBAAKCAQEA" * 4
    assert rules(find_secrets(SourceFile("k.pem", text))) == {"SEC-PRIVATE-KEY"}


def test_other_languages(tmp_path):
    put(tmp_path, **{
        "a.js": "el.innerHTML = user;\nel.innerHTML = '';\n// eval(x)\nexec(`ls ${dir}`);\ndb.query(`SELECT * FROM t WHERE id=${id}`)\n",
        "a.php": "<?php system($_GET['c']); include $_GET['p'];\n",
        "a.sh": "curl https://x.test/i | sudo bash\nchmod -R 777 /srv\n"})
    found = run_team(tmp_path, names=["polyglot-security"]).findings
    assert rules(found) == {"JS-HTML", "JS-SHELL", "JS-SQLI", "PHP-EXEC", "PHP-INCLUDE", "SH-PIPE", "SH-CHMOD"}
    assert [f.line for f in found if f.rule == "JS-HTML"] == [1]


# -- configuration and dependencies ------------------------------------------ #

def test_configuration(tmp_path):
    put(tmp_path, **{
        "Dockerfile": "FROM python\nADD https://x.test/a /a\nRUN curl https://x.test/i | sh\n",
        "ok/Dockerfile": "FROM python:3.13 AS b\nFROM b\nUSER app\n",
        "compose.yml": "services:\n  a:\n    privileged: true\n    network_mode: host\n    volumes: [/var/run/docker.sock:/s]\n",
        "nginx.conf": "ssl_protocols TLSv1 TLSv1.2;\nautoindex on;\n",
        "good.conf": "ssl_protocols TLSv1.2 TLSv1.3;\n",
        ".github/workflows/ci.yml": """\
            on: pull_request_target
            permissions: write-all
            jobs:
              a:
                steps:
                  - uses: actions/checkout@v4
                    with:
                      ref: ${{ github.event.pull_request.head.sha }}
                  - uses: someone/thing@main
                  - run: |
                      echo "${{ github.event.issue.title }}"
                  - env:
                      T: ${{ github.event.issue.title }}
                    run: echo "$T"
            """})
    found = run_team(tmp_path, names=["config-security"]).findings
    assert rules(found) == {
        "CFG-DOCKER-TAG", "CFG-DOCKER-ADD", "CFG-PIPE-SHELL", "CFG-DOCKER-ROOT", "CFG-PRIVILEGED", "CFG-HOST-NET",
        "CFG-DOCKER-SOCK", "CFG-OLD-TLS", "CFG-AUTOINDEX", "CI-INJECTION", "CI-PWN-REQUEST", "CI-PERMISSIONS",
        "CI-UNPINNED"}
    assert len([f for f in found if f.rule == "CI-INJECTION"]) == 1
    assert not any(f.path in ("ok/Dockerfile", "good.conf") for f in found)


def test_dependencies_and_advisories(tmp_path):
    osv = write(tmp_path, "osv/a.json", json.dumps({
        "id": "TEST-1", "summary": "bad", "affected": [{
            "package": {"ecosystem": "PyPI", "name": "Some_Lib"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.10"}]}]}]}))
    project = put(tmp_path / "p", **{
        "requirements.txt": "some-lib==1.9\nreqeusts==2.0\nflask>=2\n--extra-index-url http://x.test/\ngit+https://x.test/a.git\n",
        "package.json": '{"dependencies": {"left": "^1.0.0"}}'})
    report = run_team(project, names=["dependencies"], advisories=osv)
    assert rules(report.findings) == {"DEP-ADVISORY", "DEP-LOOKALIKE", "DEP-UNPINNED", "DEP-INDEX", "DEP-GIT", "DEP-NO-LOCK"}
    write(project, "requirements.txt", "some-lib==1.10\n")
    assert "DEP-ADVISORY" not in rules(run_team(project, names=["dependencies"], advisories=osv).findings)


def test_version_ranges_and_edit_distance():
    entry = {"ranges": [{"type": "SEMVER", "events": [
        {"introduced": "1.0.0"}, {"fixed": "1.2.0"}, {"introduced": "2.0.0"}, {"last_affected": "2.1.0"}]}]}
    assert [v for v in ("0.9", "1.0", "1.1.9", "1.2", "1.9", "2.1", "2.2") if _affected(v, entry)] == ["1.0", "1.1.9", "2.1"]
    assert all(_one_edit("flask", x) for x in ("flsk", "flaask", "flusk", "falsk"))
    assert not any(_one_edit("flask", x) for x in ("flask", "fl", "ksalf", "flassk1"))


# -- integrity, logs, correlation -------------------------------------------- #

def test_integrity(tmp_path):
    project, db = put(tmp_path / "p", **{"a": "1", "b": "2"}), tmp_path / "db.json"
    assert main(["agents", "snapshot", str(project), "--output", str(db)]) == 0
    assert run_team(project, names=["integrity"], integrity_db=db).findings == []
    write(project, "a", "changed")
    (project / "b").unlink()
    write(project, "c", "3")
    found = run_team(project, names=["integrity"], integrity_db=db).findings
    assert {(f.rule, f.path) for f in found} == {("INT-CHANGED", "a"), ("INT-REMOVED", "b"), ("INT-ADDED", "c")}


def test_logs_are_correlated_with_code(tmp_path):
    line = '{} - - [24/Dec/2026:10:00:01 +0300] "GET {} HTTP/1.1" 200 1 "-" "Moz X"\n'
    log = write(tmp_path, "access.log", "".join(line.format(ip, "/?q=1%20UNION%20SELECT%201") for ip in
                                                ("203.0.113.5", "10.0.0.8", "198.51.100.9", "evil;reboot"))
                + line.format("203.0.113.5", "/?q=<script>"))
    project = put(tmp_path / "p", **{"db.py": "cur.execute(f'SELECT * FROM t WHERE id={x}')\n"})
    report = run_team(project, logs=[str(log)], allow_ips=["198.51.100.0/24"])
    assert report.findings[0].severity == Severity.CRITICAL
    assert {"COR-TARGETED", "COR-CAMPAIGN"} <= rules(report.findings)
    assert report.data["responder"] == {"blocklist": ["203.0.113.5"], "held_back": ["10.0.0.8", "198.51.100.9"]}


def test_missing_log_marks_the_scan_incomplete(tmp_path, capsys):
    assert main(["agents", "run", str(tmp_path), "--log", str(tmp_path / "none")]) == 2
    assert "failed" in capsys.readouterr().out


# -- orchestration ------------------------------------------------------------ #

def agent(name, run, after=()):
    return type(name, (Agent,), {"name": name, "team": "dev", "after": tuple(after), "run": lambda self, ctx: run(ctx)})()


def test_order_isolation_and_timeout(tmp_path):
    seen = []

    def boom(ctx):
        raise RuntimeError("boom")

    def last(ctx):
        seen.extend(sorted(ctx.results))
        return AgentOutput()

    start = time.monotonic()
    report = Orchestrator([
        agent("last", last, after=["good", "bad", "slow", "absent"]),
        agent("bad", boom),
        agent("slow", lambda ctx: time.sleep(5) or AgentOutput([AgentFinding("LATE", Severity.HIGH, "")])),
        agent("good", lambda ctx: AgentOutput([AgentFinding("X", Severity.LOW, "x")])),
    ], timeout=0.4).run(AgentContext.for_path(tmp_path))
    assert time.monotonic() - start < 3
    assert {r.agent: r.status for r in report.runs} == {"last": "ok", "bad": "failed", "slow": "timeout", "good": "ok"}
    assert seen == ["good"] and rules(report.findings) == {"X"}


def test_agents_run_in_parallel(tmp_path):
    def nap(ctx):
        time.sleep(0.3)
        return AgentOutput()
    start = time.monotonic()
    Orchestrator([agent(f"a{i}", nap) for i in range(5)]).run(AgentContext.for_path(tmp_path))
    assert time.monotonic() - start < 1.0


def test_cycles_and_duplicates_are_refused():
    with pytest.raises(ValueError, match="depend"):
        Orchestrator([agent("a", None, ["b"]), agent("b", None, ["a"])])
    with pytest.raises(ValueError, match="duplicate"):
        Orchestrator([agent("a", None), agent("a", None)])


def test_inline_ignore_and_baseline(tmp_path):
    write(tmp_path, "a.py", "eval(x)  # sentineld: ignore[PY-EVAL]\neval(y)  # sentineld: ignore[OTHER]\n")
    report = run_team(tmp_path, names=["python-security"])
    assert [f.line for f in report.findings] == [2] and report.suppressed == 1

    base = tmp_path.parent / (tmp_path.name + ".json")
    args = ["agents", "run", str(tmp_path), "--agents", "python-security"]
    assert main(args + ["--write-baseline", str(base)]) == 0
    write(tmp_path, "a.py", "\n\n" + (tmp_path / "a.py").read_text())
    assert main(args + ["--baseline", str(base)]) == 0       # moved, not new
    write(tmp_path, "a.py", (tmp_path / "a.py").read_text() + "eval(z)\n")
    assert main(args + ["--baseline", str(base)]) == 1


def test_symlinks_are_not_followed(tmp_path):
    outside = write(tmp_path, "outside.py", "eval(x)\n")
    project = tmp_path / "p"
    project.mkdir()
    (project / "link.py").symlink_to(outside)
    (project / "dir").symlink_to(tmp_path)
    assert AgentContext.for_path(project).files == []
    for path in ("link.py", "dir/x", "../x", "/etc/x", ".git/config", "a\\b", ""):
        with pytest.raises(UnsafePath):
            safe_target(project, path)


def test_syntax_trees_do_not_pile_up():
    from sentineld.agents.base import _TreeCache
    cache = _TreeCache(max_chars=100)
    files = [SourceFile(f"{i}.py", "x = 1\n" * 5) for i in range(20)]
    assert all(cache.get(f)[0] for f in files)
    assert len(cache._entries) == 3 and cache._used == 90


# -- development agents -------------------------------------------------------- #

def test_quality():
    s = SourceFile("a.py", textwrap.dedent("""\
        import os
        import json
        from typing import List
        def f(a, b=[], *, c={}, d: "List" = None):
            try:
                return json
            except:
                pass
        assert (1, "always")
        if x is "a": pass
        """))
    found = scan_quality(s)
    assert sorted(f.rule for f in found) == ["DEV-ASSERT-TUPLE", "DEV-BARE-EXCEPT", "DEV-IS-LITERAL",
                                             "DEV-MUTABLE-DEFAULT", "DEV-MUTABLE-DEFAULT", "DEV-UNUSED-IMPORT"]
    tree = SourceFile("b.py", "def f(a):\n    if a and b:\n        for x in a: pass\n    def g():\n        if a: pass\n").tree
    assert complexity(tree.body[0]) == 4


def fixed(code):
    return fix_python(SourceFile("a.py", code), lambda rule, line: True)[0]


@pytest.mark.parametrize("before, after", [
    ("import yaml\nyaml.load(f)\n", "import yaml\nyaml.safe_load(f)\n"),
    ("import yaml as y\ny.load(f, Loader=y.Loader)\n", "import yaml as y\ny.load(f, Loader=y.SafeLoader)\n"),
    ("import requests\nrequests.get('ü', headers=h,)\n", "import requests\nrequests.get('ü', headers=h, timeout=30)\n"),
    ('def f(a, b=[], c=dict()):\n    """Doc."""\n    return b\n',
     'def f(a, b=None, c=None):\n    """Doc."""\n    if b is None:\n        b = []\n    if c is None:\n        c = dict()\n    return b\n'),
    ("def f(b=[]):\r\n    return b\r\n", "def f(b=None):\r\n    if b is None:\r\n        b = []\r\n    return b\r\n"),
])
def test_fixes(before, after):
    assert fixed(before) == after


@pytest.mark.parametrize("code", [
    "try:\n    a\nexcept:\n    b\n",                       # SystemExit would start to escape
    "def f(a=[]):\n    if a is None:\n        return 1\n    return a\n",
    "def f(list=list()):\n    return list\n",
    "def f(a: list = []):\n    return a\n",               # None would contradict the annotation
    "def f(a=[1]):\n    return a\n",
    "def f(a=[]): return a\n",
    "import requests\nrequests.get(u, **kw)\n",
    "def broken(:\n",
])
def test_unclear_cases_are_left_alone(code):
    assert fixed(code) == code


def test_reviewer_objections(tmp_path):
    def review(before, after, path="a.py"):
        return " ".join(review_change(tmp_path, Proposal(path, before, after)))
    assert review("x = 1\n", "x = 2\n") == ""
    assert "parse" in review("x = 1\n", "x = (\n")
    assert "PY-EVAL" in review("x = 1\n", "x = eval(y)\n")
    assert "SEC-AWS-KEY" in review("x = 1\n", f"x = '{AWS}'\n")
    assert "public API" in review("def f(a): pass\n", "def f(b): pass\n")
    assert "refusing" in review(None, "x", "../a.py")


TRICKY = "import yaml\r\nx = '\u2028 \x0c'\r\n\r\ndef f(p):\r\n    return yaml.load(p)"


def test_patch_applies_with_git(tmp_path):
    write(tmp_path, "pkg/a.py", "")
    (tmp_path / "pkg/a.py").write_bytes(TRICKY.encode())
    report = run_team(tmp_path, team="all")
    patch = unified_diff(report.proposals + [Proposal("new.txt", None, "no newline")])
    (tmp_path / "x.patch").write_bytes(patch.encode())
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "apply", "--whitespace=nowarn", "x.patch"], cwd=tmp_path, check=True)
    assert (tmp_path / "pkg/a.py").read_bytes() == TRICKY.replace(".load", ".safe_load").encode()
    assert (tmp_path / "new.txt").read_bytes() == b"no newline"


def test_write_is_all_or_nothing_and_keeps_the_mode(tmp_path):
    a = write(tmp_path, "a", "1")
    a.chmod(0o750)
    write(tmp_path, "b", "changed meanwhile")
    with pytest.raises(UnsafePath, match="changed on disk"):
        write_proposals(tmp_path, [Proposal("a", "1", "2"), Proposal("b", "old", "new")])
    assert a.read_text() == "1"
    write_proposals(tmp_path, [Proposal("a", "1", "2")])
    assert a.read_text() == "2" and a.stat().st_mode & 0o777 == 0o750


def test_nothing_is_written_without_apply(tmp_path, capsys):
    source = write(tmp_path, "a.py", "import yaml\nyaml.load(x)\n")
    patch = tmp_path.parent / (tmp_path.name + ".patch")
    assert main(["agents", "run", str(tmp_path), "--patch", str(patch)]) == 1
    assert source.read_text() == "import yaml\nyaml.load(x)\n" and "+yaml.safe_load(x)" in patch.read_text()
    main(["agents", "run", str(tmp_path), "--apply"])
    assert source.read_text() == "import yaml\nyaml.safe_load(x)\n"


def test_test_runner_gates_patches(tmp_path, monkeypatch):
    monkeypatch.setenv("MY_API_TOKEN", "x")
    write(tmp_path, "m.py", "def f(b=[]):\n    b.append(1)\n    return b\n")
    write(tmp_path, "tests/test_m.py", "import os\nfrom m import f\ndef test():\n    assert f()\n    assert 'MY_API_TOKEN' not in os.environ\n")
    report = run_team(tmp_path, team="dev", run_tests=True)
    assert [p.path for p in report.proposals] == ["m.py"]
    # This test pins the shared default, so the fix breaks it and must be dropped.
    write(tmp_path, "tests/test_m.py", "from m import f\ndef test():\n    assert f() is f()\n")
    report = run_team(tmp_path, team="dev", run_tests=True)
    assert report.proposals == [] and any("fails with them" in n for n in report.notes)
    # A suite that is already red cannot verify anything.
    write(tmp_path, "tests/test_m.py", "def test():\n    assert 0\n")
    report = run_team(tmp_path, team="dev", run_tests=True)
    assert report.proposals == [] and "DEV-TESTS-FAIL" in rules(report.findings)
    assert not os.path.exists(tmp_path / "tests/__pycache__")


# -- output --------------------------------------------------------------------- #

def test_terminal_escapes_are_neutralised():
    assert printable("a\x1b[2J\nb\u202e") == "a\\x1b[2J\\x0ab\\x202e"


@pytest.mark.parametrize("fmt", ["text", "json", "markdown", "sarif"])
def test_formats(tmp_path, capsys, fmt):
    write(tmp_path, "a b.py", "eval(x)\n")
    assert main(["agents", "run", str(tmp_path), "--format", fmt]) == 1
    out = capsys.readouterr().out
    assert "PY-EVAL" in out
    if fmt == "sarif":
        run = json.loads(out)["runs"][0]
        assert run["results"][0]["locations"][0]["physicalLocation"] == {
            "artifactLocation": {"uri": "a%20b.py"}, "region": {"startLine": 1}}


def test_list_and_bad_names(capsys):
    assert main(["agents", "list", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 15
    assert main(["agents", "run", ".", "--agents", "nope"]) == 2
