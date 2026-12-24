"""Findings of the independent review of 1.2.2, each with its regression test."""
import io
import json
import os
import signal
import subprocess
import sys
import threading
import time

import pytest

import sentineld.host_scan as host_scan
from sentineld import NetSentry, Severity, scan_host, scan_request
from sentineld.agents import Agent, AgentContext, AgentFinding, AgentOutput, DevTeam, Orchestrator, Proposal, run_team
from sentineld.agents.base import SourceFile
from sentineld.agents.code_security import find_secrets
from sentineld.agents.infra_security import scan_config
from sentineld.agents.patching import UnsafePath, write_output
from sentineld.agents.polyglot import scan_polyglot
from sentineld.cli import build_parser, main
from sentineld.live import LiveAnalyzer, follow
from sentineld.log_analyzer import parse_line
from tests.test_devteam import CODE, PLAN, TESTS, Scripted, api, message, project  # noqa: F401

LINE = '{} - - [24/Dec/2026:10:{:02}:{:02} +0300] "GET {} HTTP/1.1" {} 1 "-" "Mozilla/5.0 X"'


def techniques(findings):
    return {f.technique for f in findings if f.severity >= Severity.MEDIUM}


# -- writing through planted links ------------------------------------------------- #

@pytest.mark.parametrize("option", ["--patch", "--output", "--write-baseline"])
@pytest.mark.parametrize("inside", [True, False])
def test_output_does_not_follow_a_planted_link(tmp_path, monkeypatch, option, inside):
    root, victim = tmp_path / "p", tmp_path / "victim"
    root.mkdir()
    victim.write_text("mine")
    (root / "out").symlink_to(victim)
    (root / "dir").symlink_to(tmp_path)
    (root / "a.py").write_text("import yaml\nyaml.load(x)\n")
    if inside:
        monkeypatch.chdir(root)
    prefix = "" if inside else f"{root}/"
    for name in ("out", "dir/victim"):
        assert main(["agents", "run", str(root), option, prefix + name]) == 2
    assert victim.read_text() == "mine"


def test_ordinary_output_paths_work(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "mine").symlink_to(tmp_path / "real")
    write_output(str(tmp_path / "mine/a"), "x", tmp_path / "real/project")      # the user's own link, above the project
    write_output("/dev/null", "x")
    write_output(str(tmp_path / "real/a"), "y")
    assert (tmp_path / "real/a").read_text() == "y"
    with pytest.raises(UnsafePath):
        write_output(str(tmp_path / "mine"), "x")


# -- time limits ---------------------------------------------------------------------- #

@pytest.mark.parametrize("name, unit", [
    ("Dockerfile", "curl "), ("Dockerfile", "ENV token"), (".github/workflows/a.yml", "${{ github.event.issue."),
    ("a.yml", " "), (".env", "TOKEN"), ("a.conf", "ssl_protocols ")])
def test_long_lines_take_linear_time(name, unit):
    source = SourceFile(name, "RUN " + unit * (300_000 // len(unit)))
    start = time.process_time()
    scan_config(source)
    find_secrets(source)
    assert time.process_time() - start < 2


@pytest.mark.parametrize("unit", ["include)?:list($a,$b)=", "<<<a{}\n", "filter_var("])
def test_php_analysis_stays_bounded(unit):
    code = "<?php " + "".join(unit.format(i) for i in range(100_000 // len(unit)))
    start = time.process_time()
    scan_polyglot(SourceFile("a.php", code))
    assert time.process_time() - start < 5


@pytest.mark.parametrize("line, hit", [
    ("RUN curl https://x.test/i | sh", True), ("RUN curl x|sudo bash", True), ("RUN curl x; ls | sh", False),
    ("RUN echo hi | sh", False), ("RUN curl x | grep y", False)])
def test_download_into_shell(line, hit):
    found = scan_config(SourceFile("Dockerfile", "FROM a:1\n" + line + "\nUSER x\n"))
    assert ("CFG-PIPE-SHELL" in {f.rule for f in found}) is hit


@pytest.mark.parametrize("text, hit", [
    ("${{ github.event.issue.title }}", True), ("${{ github.sha }} ${{ github.head_ref }}", True),
    ("${{ github.sha }}", False), ("${{ github.event.issue.title", False)])
def test_untrusted_expressions(text, hit):
    found = scan_config(SourceFile(".github/workflows/a.yml", f"on: push\njobs:\n  a:\n    steps:\n      - run: echo {text}\n"))
    assert ("CI-INJECTION" in {f.rule for f in found}) is hit


@pytest.mark.skipif(not hasattr(signal, "ITIMER_PROF"), reason="needs POSIX timers")
def test_a_stalled_run_is_ended():
    code = ("import re, signal, sentineld.agents.cli as c\n"
            "real = signal.setitimer\n"
            "signal.setitimer = lambda which, s: real(which, min(s, 1))\n"
            "from sentineld.agents.infra_security import ConfigAgent\n"
            "ConfigAgent.run = lambda self, ctx: re.match('(a+)+$', 'a' * 60 + 'b')\n"
            "from sentineld.cli import main\n"
            "main(['agents', 'run', '.', '--agents', 'config-security', '--timeout', '1'])\n")
    done = subprocess.run([sys.executable, "-c", code], timeout=60, capture_output=True)
    assert done.returncode == -signal.SIGPROF


# -- fields ------------------------------------------------------------------------------ #

@pytest.mark.parametrize("path, body", [
    ("/?note=it%27s&user=admin%27--&p=x", None),
    ("/", '{"note": "it\'s", "user": "admin\'--"}'),
    ("/", '{"a": [{"b": ["admin\'--"]}]}'),
    ("/", "note=it%27s&user=admin%27--"),
    (b"/?note=it%27s&user=admin%27--", None),
])
def test_an_earlier_quote_does_not_hide_an_attack(path, body):
    assert "quote_comment" in techniques(scan_request("POST", path, None, body))


def test_fields_in_an_access_log():
    live = LiveAnalyzer()
    alerts = live.feed(LINE.format("203.0.113.5", 0, 0, "/?note=it%27s&user=admin%27--", 200))
    assert "quote_comment" in {a["technique"] for a in alerts}


@pytest.mark.parametrize("body", ['{"a": "it\'s", "b": "O\'Reilly", "n": 5, "x": null}', "[" * 50_000, "{bad", "a=it's&b=c"])
def test_ordinary_and_broken_bodies_are_quiet(body):
    assert techniques(scan_request("POST", "/", None, body)) == set()


def test_bytes_headers():
    assert "union_select" in techniques(scan_request("GET", b"/", {b"User-Agent": b"1 UNION SELECT 2"}))


@pytest.mark.parametrize("stamp, user", [
    ("24/Dec/2026:10:00:01 +0300", "a b"), ("24/Dec/2026:10:00:01 +0300", "x [y"), ("2026-12-24T07:00:01Z", "-"),
    ("2026-12-24T10:00:01+03:00", "-")])
def test_log_line_variants(stamp, user):
    ev = parse_line(f'1.1.1.1 - {user} [{stamp}] "GET /a HTTP/1.1" 200 1')
    assert ev.path == "/a" and ev.time.timestamp() == 1798095601


# -- continuous monitoring ------------------------------------------------------------------ #

def test_live_alerts_repeat_and_expire():
    live = LiveAnalyzer(repeat_after=60, idle_after=600, enum_distinct_paths=3)

    def names(*args):
        return {a["technique"] for a in live.feed(LINE.format(*args))}
    assert "script_tag" in names("a", 0, 0, "/?q=<script>", 200)
    assert names("a", 0, 30, "/?q=<script>", 200) == set()
    assert "script_tag" in names("a", 1, 30, "/?q=<script>", 200)
    assert names("a", 1, 31, "/x", 200) == set()
    assert names("a", 1, 32, "/y", 200) == {"path_enumeration"}
    assert names("a", 30, 0, "/z", 200) == set()              # a new visit
    assert live.feed("nonsense") == [] and live.unparsed_lines == 1


def test_live_memory_is_bounded():
    live = LiveAnalyzer(max_sources=50)
    for i in range(500):
        live.feed(LINE.format(f"10.0.{i // 250}.{i % 250}", 0, 0, f"/?q=<script>{i}", 200))
    assert len(live._sources) == len(live._analyzer._state) == 50 and live._analyzer.findings == []


def test_follow_survives_rotation_and_truncation(tmp_path):
    log, done, got = tmp_path / "log", threading.Event(), []
    log.write_text("old\n")

    def reader():
        for line in follow(str(log), poll=0.01, stop=done.is_set):
            got.append(line)

    def add(text, mode="a"):
        with open(log, mode) as fh:
            fh.write(text)
        wanted = text.strip().split("\n")[-1]
        deadline = time.monotonic() + 10
        while wanted not in got and time.monotonic() < deadline:
            time.sleep(0.01)
    thread = threading.Thread(target=reader)
    thread.start()
    time.sleep(0.2)
    add("one\ntwo\n")
    os.rename(log, tmp_path / "log.1")
    add("three\n", "w")
    add("4\n", "w")
    done.set()
    thread.join(10)
    assert got == ["one", "two", "three", "4"]


def test_follow_reports_before_the_input_ends():
    proc = subprocess.Popen([sys.executable, "-m", "sentineld.cli", "logs", "-", "--follow", "--json"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        proc.stdin.write(LINE.format("203.0.113.5", 0, 0, "/?q=<script>", 200) + "\n")
        proc.stdin.flush()
        alert = json.loads(proc.stdout.readline())       # stdin is still open here
        assert alert["ip"] == "203.0.113.5" and alert["time"].startswith("2026-12-24T10:00:00")
        proc.stdin.close()
        assert proc.wait(20) == 1
    finally:
        proc.kill()
        proc.stdout.close()


# -- orchestration --------------------------------------------------------------------------- #

@pytest.mark.parametrize("result", [
    [AgentFinding("X", Severity.LOW, "m")], AgentOutput([AgentFinding("X", "HIGH", "m")]), AgentOutput(["x"]),
    AgentOutput(notes=[1]), AgentOutput(proposals=["x"])])
def test_a_malformed_result_only_fails_its_agent(tmp_path, result):
    def make(label, value):
        return type(label, (Agent,), {"name": label, "team": "dev", "run": lambda self, ctx: value})()
    good = AgentOutput([AgentFinding("OK", Severity.LOW, "fine")])
    report = Orchestrator([make("bad", result), make("good", good)]).run(AgentContext.for_path(tmp_path))
    assert [r.status for r in report.runs] == ["failed", "ok"] and [f.rule for f in report.findings] == ["OK"]


def test_ignored_proposals_are_mentioned(tmp_path):
    class Mine(Agent):
        name, team = "mine", "dev"

        def run(self, ctx):
            return AgentOutput(proposals=[Proposal("a", None, "x")])
    report = Orchestrator([Mine()]).run(AgentContext.for_path(tmp_path))
    assert report.proposals == [] and any("ignored" in n for n in report.notes)


# -- hiding code ------------------------------------------------------------------------------- #

def test_code_cannot_hide_from_the_scan(tmp_path):
    (tmp_path / "nul.js").write_bytes(b"/*\0*/ eval(req.query.x)\n")
    (tmp_path / "wide.py").write_bytes("eval(x)\n".encode("utf-16"))
    (tmp_path / "seven.py").write_text("# coding: utf-7\n")
    (tmp_path / "turkish.py").write_bytes("# coding: iso-8859-9\nx = 'ş'\n".encode("iso-8859-9"))
    (tmp_path / "link.py").symlink_to(tmp_path / "wide.py")
    report = run_team(tmp_path, team="security")
    assert {(f.path, f.rule) for f in report.findings} == {
        ("nul.js", "JS-EVAL"), ("wide.py", "PY-EVAL"), ("seven.py", "PY-ENCODING")}
    assert any("not followed" in n for n in report.notes)


# -- the development team -------------------------------------------------------------------------- #

def test_unapproved_work_is_never_applied(api, project):  # noqa: F811
    replies, _ = api
    replies += [message(PLAN), message(CODE), message(TESTS), message({"approve": False, "issues": ["no"]})]
    before = (project / "m.py").read_text()
    assert main(["dev", "x", str(project), "--allow-upload", "--rounds", "1", "--apply"]) == 1
    assert (project / "m.py").read_text() == before and not (project / "tests").exists()


@pytest.mark.parametrize("name", [".npmrc", ".pypirc", ".netrc", "secrets.yml", "credentials", "kubeconfig", "id_rsa", "a.pem"])
def test_secret_files_are_withheld_by_name(tmp_path, name):
    (tmp_path / name).write_text("plain text\n")
    (tmp_path / "secrets.py").write_text("x = 1\n")
    assert DevTeam(tmp_path, Scripted()).withheld == [name]


@pytest.mark.parametrize("path", ["requirements.txt", "Dockerfile", "build.rs", "Gemfile", "sub/webpack.config.js"])
def test_more_protected_files(tmp_path, path):
    assert DevTeam(tmp_path, Scripted()).apply_edits([{"path": path, "old": "", "new": "x"}])


# -- defaults and tools nothing used to check --------------------------------------------------------- #

def test_the_sentry_listens_on_loopback_by_default():
    assert NetSentry([0]).bind_host == "127.0.0.1"
    assert build_parser().parse_args(["sentry", "--ports", "1"]).host == "127.0.0.1"


def test_host_scan_finds_ports_and_processes(monkeypatch):
    monkeypatch.setattr(host_scan, "_listening_ports", lambda: [22, 4444, 9999])
    monkeypatch.setattr(host_scan, "_processes", lambda: ["/usr/bin/python3 sqlmap.py -u x", "nginx: worker"])
    found = scan_host(extra_ports={9999: "mine"})
    assert {(i.kind, i.severity) for i in found} == {("port", Severity.HIGH), ("process", Severity.HIGH)}
    assert sorted(i.detail for i in found if i.kind == "port") == ["TCP/4444 LISTEN", "TCP/9999 LISTEN"]
    assert len([i for i in found if i.kind == "process"]) == 1
    assert main(["host", "--port", "9999:mine"]) == 1


@pytest.mark.parametrize("fmt, check", [
    ("json", lambda t: json.loads(t)["findings"][0]["rule"] == "PY-EVAL"),
    ("sarif", lambda t: json.loads(t)["version"] == "2.1.0"),
    ("markdown", lambda t: t.startswith("# sentineld report") and "| HIGH | PY-EVAL | a.py:1 |" in t),
    ("text", lambda t: t.startswith("Agents\n"))])
def test_each_format_is_that_format(tmp_path, capsys, fmt, check):
    (tmp_path / "a.py").write_text("eval(x)\n")
    main(["agents", "run", str(tmp_path), "--agents", "python-security", "--format", fmt])
    assert check(capsys.readouterr().out)


def test_a_narrow_terminal_encoding_does_not_lose_the_report(monkeypatch):
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1254")
    monkeypatch.setattr(sys, "stdout", out)
    assert main(["scan", "GET", "/?q=<script>漢"]) == 1
    out.flush()
    assert b"script_tag" in out.buffer.getvalue()
