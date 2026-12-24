import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from sentineld.agents import ClaudeProvider, DevTeam, LLMError
from sentineld.cli import main

SECRET = "AKIA" + "QWERTYUIOPASDFGH"
PLAN = {"summary": "s", "files_to_read": ["m.py", "keys.py"], "steps": ["x"], "acceptance": ["y"]}
CODE = {"edits": [{"path": "m.py", "old": "return a", "new": "return a + b"}], "notes": ""}
TESTS = {"edits": [{"path": "tests/test_m.py", "old": "", "new": "from m import add\ndef test_add():\n    assert add(1, 2) == 3\n"}], "notes": ""}
YES = {"approve": True, "issues": []}


@pytest.fixture
def project(tmp_path):
    (tmp_path / "m.py").write_text("def add(a, b):\n    return a\n")
    (tmp_path / "keys.py").write_text(f"K = '{SECRET}'\n")
    (tmp_path / ".env").write_text("A=1\n")
    return tmp_path


class Scripted:
    """Plays back answers in order and records what was asked."""

    def __init__(self, *answers):
        self.answers, self.asked = list(answers), []

    def complete(self, role, system, prompt, schema):
        self.asked.append((role, prompt))
        expected, answer = self.answers.pop(0)
        assert role == expected
        return answer


def test_happy_path_with_real_tests(project):
    llm = Scripted(("architect", PLAN), ("coder", CODE), ("test-author", TESTS), ("security-reviewer", YES))
    result = DevTeam(project, llm, run_tests=True).run("fix add")
    assert result.approved and result.tests == "passed" and result.rounds == 1
    assert "+    return a + b" in result.patch and "new file mode" in result.patch
    assert (project / "m.py").read_text() == "def add(a, b):\n    return a\n"      # nothing written
    assert result.withheld == [".env", "keys.py"]
    assert not any(SECRET in prompt or "A=1" in prompt for _, prompt in llm.asked)


def test_failing_tests_send_the_coder_back(project):
    wrong = {"edits": [{"path": "m.py", "old": "return a", "new": "return b"}], "notes": ""}
    right = {"edits": [{"path": "m.py", "old": "return b", "new": "return a + b"}], "notes": ""}
    llm = Scripted(("architect", PLAN), ("coder", wrong), ("test-author", TESTS), ("security-reviewer", YES),
                   ("coder", right), ("test-author", {"edits": [], "notes": ""}), ("security-reviewer", YES))
    result = DevTeam(project, llm, run_tests=True).run("fix add")
    assert result.approved and result.rounds == 2
    assert "the test suite failed" in llm.asked[4][1]


def test_gate_overrides_the_model(project):
    bad = {"edits": [{"path": "m.py", "old": "return a", "new": "return eval(a)"}], "notes": ""}
    llm = Scripted(("architect", PLAN), ("coder", bad), ("test-author", TESTS))
    result = DevTeam(project, llm, rounds=1).run("x")
    assert not result.approved and "PY-EVAL" in result.issues[0]


def test_reviewer_can_refuse(project):
    no = {"approve": False, "issues": ["wrong"]}
    llm = Scripted(("architect", PLAN), ("coder", CODE), ("test-author", TESTS), ("security-reviewer", no))
    result = DevTeam(project, llm, rounds=1).run("x")
    assert not result.approved and result.issues == ["wrong"]


@pytest.mark.parametrize("path, tests_only", [
    ("../x.py", False), ("/etc/x", False), (".github/workflows/ci.yml", False), (".GitHub/x", False),
    (".env", False), ("sub/.env.local", False), ("keys.py", False), ("CLAUDE.md", False), ("a//b", False),
    ("./m.py", False), ("other.py", True)])
def test_forbidden_paths(project, path, tests_only):
    team = DevTeam(project, Scripted())
    assert team.apply_edits([{"path": path, "old": "", "new": "x"}], tests_only)
    assert team.proposals() == []


def test_edits_are_all_or_nothing(project):
    team = DevTeam(project, Scripted())
    problems = team.apply_edits(CODE["edits"] + [{"path": "m.py", "old": "missing", "new": ""}])
    assert "0 times" in problems[0] and team.proposals() == []


# -- the API client, against a local server ----------------------------------- #

@pytest.fixture
def api(monkeypatch):
    replies, seen = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            seen.append((self.path, dict(self.headers.items()), body))
            status, headers, reply = replies.pop(0)
            data = json.dumps(reply).encode()
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    for name in ("http_proxy", "HTTP_PROXY", "SENTINELD_MODEL"):
        monkeypatch.delenv(name, raising=False)
    yield replies, seen
    server.shutdown()
    server.server_close()


def message(data, stop="end_turn"):
    return 200, {}, {"stop_reason": stop, "usage": {"input_tokens": 3, "output_tokens": 2},
                     "content": [{"type": "thinking", "thinking": "..."}, {"type": "text", "text": json.dumps(data)}]}


def test_request_shape_and_retry(api):
    replies, seen = api
    replies += [(529, {"retry-after": "0"}, {}), message({"a": 1})]
    p = ClaudeProvider()
    assert p.complete("coder", "sys", "hi", {"type": "object"}) == {"a": 1}
    assert len(seen) == 2 and (p.input_tokens, p.output_tokens) == (3, 2)
    path, headers, body = seen[1]
    headers = {k.lower(): v for k, v in headers.items()}
    assert path == "/v1/messages" and headers["authorization"] == "Bearer test-key"
    assert headers["anthropic-version"] == "2026-10-21"
    assert set(body) == {"model", "max_tokens", "system", "messages", "output_config"}
    assert body["output_config"] == {"format": {"type": "json_schema", "schema": {"type": "object"}}}


@pytest.mark.parametrize("reply, text", [
    ((401, {}, {"error": {"message": "bad key"}}), "bad key"),
    ((302, {"location": "http://127.0.0.1:1/"}, {}), "302"),
    (message({}, "refusal"), "refusal"),
    (message({}, "max_tokens"), "max_tokens"),
    (message([1]), "JSON object"),
])
def test_api_failures(api, reply, text):
    api[0].append(reply)
    with pytest.raises(LLMError, match=text) as error:
        ClaudeProvider().complete("coder", "", "", {})
    assert len(api[1]) == 1 and "test-key" not in str(error.value)


def test_limits_and_configuration(api, monkeypatch):
    with pytest.raises(LLMError, match="max-calls"):
        ClaudeProvider(max_calls=0).complete("coder", "", "", {})
    with pytest.raises(LLMError, match="https"):
        ClaudeProvider(base_url="http://example.com")
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    with pytest.raises(LLMError, match="ANTHROPIC_API_KEY"):
        ClaudeProvider()


def test_command_line_end_to_end(api, project, capsys):
    replies, seen = api
    assert main(["dev", "fix add", str(project)]) == 2 and not seen        # no consent, no request
    replies += [message(PLAN), message(CODE), message(TESTS), message(YES)]
    assert main(["dev", "fix add", str(project), "--allow-upload", "--run-tests", "--apply"]) == 0
    assert (project / "m.py").read_text() == "def add(a, b):\n    return a + b\n"
    assert (project / "tests/test_m.py").exists()
    assert "return a + b" in capsys.readouterr().out
