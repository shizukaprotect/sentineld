"""Alerts to a webhook, received by a small server on this machine."""

import io
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sentineld import notify
from sentineld.cli import main
from sentineld.notify import Notifier, check_url, read_url

LINE = '{} - - [25/Dec/2026:07:00:00 +0300] "GET {} HTTP/1.1" 200 10 "-" "{}"\n'
UNION = "/S3CRET?S3CRET=1%27%20UNION%20SELECT%20S3CRET%20FROM%20users--"


class Hook(ThreadingHTTPServer):
    """Keeps what it receives. *answers* holds (status, headers) for the next requests, then 204."""

    daemon_threads = True

    def __init__(self):
        self.got, self.answers, self.slow = [], [], threading.Event()
        self.slow.set()
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.server_address[1]}/hook/T0K3N"

    def wait(self, count, seconds=10.0):
        deadline = time.monotonic() + seconds
        while len(self.got) < count and time.monotonic() < deadline:
            time.sleep(0.005)
        return self.got


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.slow.wait(10)
        self.server.got.append((self.path, dict(self.headers), body))
        status, headers = self.server.answers.pop(0) if self.server.answers else (204, {})
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()

    do_GET = do_POST

    def log_message(self, *args):
        pass


@pytest.fixture
def hook(monkeypatch):
    monkeypatch.setattr(notify, "_GATHER", 0.02)
    server = Hook()
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    yield server
    server.slow.set()
    server.shutdown()
    server.server_close()


def alert(technique="union_select", severity="HIGH", ip="192.0.2.9", category="sqli"):
    return {"severity": severity, "category": category, "technique": technique, "ip": ip, "time": None, "description": "d",
            "where": "w", "evidence": "S3CRET", "status": 200}


def quick(url, every=0.05, **options):
    told = []
    notifier = Notifier(url, tell=told.append, **options)
    notifier.every = every
    return notifier, told


def test_the_summary(hook):
    with Notifier(hook.url, name="web-1") as notifier:
        for i in range(5):
            notifier.add(alert(ip=f"192.0.2.{i}"))
        notifier.add(alert("script_tag", "MEDIUM", category="xss", ip="-"))
    ((path, headers, body),) = hook.got
    report = json.loads(body)
    assert path == "/hook/T0K3N" and headers["Content-Type"] == "application/json"
    assert report.pop("since") <= report.pop("until")
    assert report == {
        "source": "sentineld", "name": "web-1", "alerts": 6, "highest": "HIGH", "severities": {"HIGH": 5, "MEDIUM": 1},
        "kinds": [{"severity": "HIGH", "kind": "sqli/union_select", "alerts": 5, "address_count": 5},
                  {"severity": "MEDIUM", "kind": "xss/script_tag", "alerts": 1, "address_count": 0}],
        "more_kinds": 0}


def test_addresses_only_when_asked_and_only_real_ones(hook):
    with Notifier(hook.url, addresses=True) as notifier:
        for ip in ("192.0.2.4", "192.0.2.3", "2001:db8::1", "192.0.2.4", "<!channel> S3CRET", "192.0.2.5"):
            notifier.add(alert(ip=ip))
    (kind,) = json.loads(hook.got[0][2])["kinds"]
    assert kind["address_count"] == 4 and kind["addresses"] == ["192.0.2.3", "192.0.2.4", "192.0.2.5"]


@pytest.mark.parametrize("shape, pick", [
    ("slack", lambda body: json.loads(body)["text"]),
    ("discord", lambda body: json.loads(body)["content"]),
    ("ntfy", lambda body: body.decode()),
])
def test_text_is_escaped_for_its_target(hook, shape, pick):
    name = "<!channel> *a* @everyone\n\x1b[31m"
    with Notifier(hook.url, shape, name=name, addresses=True) as notifier:
        notifier.add(alert())
        notifier.add(alert(ip="192.0.2.8"))
        for i in range(11):
            notifier.add(alert(f"rule_{i}", "LOW", category="sigma"))
    text = pick(hook.got[0][2])
    first, second, *rest = text.split("\n")
    assert "\x1b" not in text and len(rest) == 10 and len(text) <= 2000
    if shape == "slack":
        assert "&lt;!channel&gt;" in first and json.loads(hook.got[0][2])["mrkdwn"] is False
    elif shape == "discord":
        assert r"\<!channel\> \*a\* \@everyone" in first and r"sqli/union\_select" in second
        assert json.loads(hook.got[0][2])["allowed_mentions"] == {"parse": []}
    else:
        assert second == "HIGH sqli/union_select: 2 from 2 addresses (192.0.2.8, 192.0.2.9)"
        assert rest[-1] == "and 2 more kinds" and "13 alerts since" in first


def test_a_flood_becomes_few_messages(hook):
    notifier, told = quick(hook.url, every=0.3)
    begun = time.monotonic()
    while time.monotonic() - begun < 0.7:
        notifier.add(alert(ip=f"192.0.2.{int(time.monotonic() * 1000) % 250}"))
        time.sleep(0.001)
    in_time = len(hook.got)
    notifier.close()
    assert 2 <= in_time <= 3 and len(hook.got) <= in_time + 1 and told == []


def test_failing_and_working_again(hook):
    hook.answers = [(500, {}), (404, {}), (429, {"Retry-After": "0"})]
    notifier, told = quick(hook.url)
    notifier.add(alert())
    hook.wait(1)
    notifier.add(alert(category="xss", technique="script_tag"))
    hook.wait(4)
    notifier.close()
    assert json.loads(hook.got[3][2])["alerts"] == 2 and len(hook.got) == 4       # nothing lost, nothing twice
    assert len(told) == 2 and "127.0.0.1: HTTP 500" in told[0] and "the watch goes on" in told[0] and "work again" in told[1]
    assert not any("T0K3N" in t for t in told)


def test_waits_get_longer_but_not_endless(hook, monkeypatch):
    waits = []
    notifier, _ = quick(hook.url, every=60)
    batch = notify._Batch()
    batch.add(alert())
    for asked in (0, 0, 300, 0, 0, 0, 9999):
        notifier._put_back(batch, notify._Failed("x", asked))
        batch, notifier._batch = notifier._batch, None
        waits.append(round(notifier._not_before - time.monotonic()))
    notifier.every = 3600
    notifier._put_back(batch, notify._Failed("x"))
    waits.append(round(notifier._not_before - time.monotonic()))
    notifier._batch = None
    notifier.close()
    assert waits == [60, 120, 300, 480, 900, 900, 900, 3600]


def test_redirects_are_not_followed(hook):
    other = Hook()
    threading.Thread(target=other.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    hook.answers = [(status, {"Location": other.url}) for status in (301, 307, 302)]
    notifier, told = quick(hook.url)
    notifier.add(alert())
    hook.wait(4)
    notifier.close()
    other.shutdown()
    other.server_close()
    assert other.got == [] and "redirects are not followed" in told[0]


def test_a_receiver_that_is_down_or_silent_does_not_stop_the_watch(hook):
    notifier, told = quick(hook.url, timeout=0.2)
    hook.slow.clear()
    begun = time.monotonic()
    for _ in range(1000):
        notifier.add(alert())
    assert time.monotonic() - begun < 1
    time.sleep(0.5)
    notifier.close()
    assert time.monotonic() - begun < 5 and "failed" in told[0] and "not sent" in told[-1]
    assert "1000 alerts were" in told[-1]

    free = Hook()
    url = free.url
    free.server_close()
    notifier, told = quick(url)
    notifier.add(alert())
    notifier.close()
    assert len(told) == 2 and "1 alert was not sent to 127.0.0.1" in told[1] and "T0K3N" not in "".join(told)


def test_memory_stays_bounded(hook, monkeypatch):
    notifier, _ = quick(hook.url, every=3600)
    notifier._not_before = time.monotonic() + 3600
    for i in range(3000):
        notifier.add(alert(f"t{i}"))
        notifier.add(alert(ip=f"10.0.{i // 250}.{i % 250}"))
    batch = notifier._batch
    assert batch.total == 6000 and len(batch.kinds) == notify._MAX_KINDS
    assert max(len(t.addresses) for t in batch.kinds.values()) == notify._MAX_ADDRESSES
    notifier.close()
    assert json.loads(hook.got[0][2])["alerts"] == 6000 and len(hook.got[0][2]) < 3000


# -- the URL -------------------------------------------------------------------------------- #

@pytest.mark.parametrize("url", ["https://example.com/a?b=c", "http://localhost:80/a", "http://127.0.0.5/", "http://[::1]:99/x"])
def test_good_urls(url):
    assert check_url(url) == url


@pytest.mark.parametrize("url", [
    "", "T0K3N", "http://example.com/T0K3N", "http://127.0.0.1.example.com/T0K3N", "http://localhost@example.com/T0K3N", "ftp://x/T0K3N",
    "https://", "https:///T0K3N", "https://u:" + "T0K3N@example.com/", "https://a:T0K3N/", "https://[T0K3N/", "https://a/\r\nT0K3N: b",
    "https://a/ T0K3N", "https://\u0131.example/T0K3N", "file:///T0K3N", "http://10.0.0.1/T0K3N", "http://0.0.0.0/T0K3N"])
def test_bad_urls_are_refused_without_repeating_them(url):
    with pytest.raises(ValueError) as error:
        check_url(url)
    assert "T0K3N" not in str(error.value)


def test_the_url_from_elsewhere(tmp_path, monkeypatch):
    monkeypatch.setenv("HOOK", " https://example.com/a\n")
    (tmp_path / "hook").write_text("https://example.com/b\nmore\n")
    assert read_url("env:HOOK") == "https://example.com/a"
    assert read_url(f"file:{tmp_path / 'hook'}") == "https://example.com/b"
    monkeypatch.delenv("HOOK")
    with pytest.raises(ValueError, match="HOOK is not set"):
        read_url("env:HOOK")
    with pytest.raises(OSError):
        read_url(f"file:{tmp_path / 'none'}")


# -- the command ---------------------------------------------------------------------------- #

def test_the_command_sends_no_text_of_the_log(hook, monkeypatch, capsys):
    monkeypatch.setenv("HOOK", hook.url)
    monkeypatch.setattr("sys.stdin", io.StringIO(LINE.format("192.0.2.9", UNION, "S3CRET ${jndi:ldap://x/a}")
                                                 + LINE.format("192.0.2.9", "/", "curl/8")))
    assert main(["logs", "-", "--follow", "--min-severity", "MEDIUM", "--notify", "env:HOOK", "--notify-name", "web"]) == 1
    ((_, headers, body),) = hook.got
    report, output = json.loads(body), capsys.readouterr()
    assert {k["kind"] for k in report["kinds"]} == {"sqli/union_select", "jndi/jndi_lookup"} and report["name"] == "web"
    assert "S3CRET" not in str(headers) + body.decode() and "192.0.2" not in body.decode()
    assert len(output.out.splitlines()) == 2 and output.err == ""


def test_the_command_goes_on_when_sending_fails(hook, monkeypatch, capsys):
    hook.answers = [(403, {})]
    monkeypatch.setattr("sys.stdin", io.StringIO(LINE.format("192.0.2.9", UNION, "Mozilla/5.0 (X11)") * 3))
    assert main(["logs", "-", "--follow", "--notify", hook.url]) == 1
    output = capsys.readouterr()
    assert "union_select" in output.out and "HTTP 403" in output.err and "T0K3N" not in output.err


@pytest.mark.parametrize("options, message", [
    (["--notify", "https://example.com/T0K3N"], "needs --follow"),
    (["--follow", "--notify-every", "5"], "need --notify"),
    (["--notify-addresses"], "need --notify"),
    (["--follow", "--notify", ""], "expected a URL"),
    (["--follow", "--notify", "http://example.com/T0K3N"], "https://"),
    (["--follow", "--notify", "http://localhost/T0K3N", "--notify-every", "0"], "between"),
    (["--follow", "--notify", "http://localhost/T0K3N", "--notify-every", "nan"], "between"),
])
def test_options_that_make_no_sense(monkeypatch, capsys, options, message):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["logs", "-", *options]) == 2
    error = capsys.readouterr().err
    assert message in error and "T0K3N" not in error


def test_a_url_on_the_command_line_is_pointed_out(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["logs", "-", "--follow", "--notify", "https://example.com/T0K3N"]) == 0
    error = capsys.readouterr().err
    assert "list of processes" in error and "T0K3N" not in error


def test_nothing_is_sent_unless_asked(monkeypatch, capsys):
    def no(*args, **kwargs):
        raise AssertionError("a notifier was made")
    monkeypatch.setattr("sentineld.cli.Notifier", no)
    monkeypatch.setattr("sys.stdin", io.StringIO(LINE.format("192.0.2.9", UNION, "x")))
    assert main(["logs", "-", "--follow"]) == 1
