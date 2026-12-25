import http.client
import json
import os
import threading

import pytest

from sentineld import panel as module
from sentineld.panel import Panel, Traffic, find_log

OK = '192.0.2.1 - - [25/Dec/2026:07:00:00 +0300] "GET /a HTTP/1.1" 200 10 "-" "Mozilla/5.0 (X11; Linux) Firefox/146.0"\n'
BAD = OK.replace("/a ", "/a?id=1%27%20UNION%20SELECT%20password%20FROM%20users-- ").replace("2.1 ", "2.9 ")


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "access.log"
    path.write_text(OK + BAD)
    return path


@pytest.fixture
def serve():
    running = []

    def start(path):
        panel = Panel(str(path) if path else None)
        threading.Thread(target=panel.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        running.append(panel)
        return panel
    yield start
    for panel in running:
        panel.shutdown()
        panel.server_close()


def ask(panel, method="POST", path="/traffic", key=None, host=None, body='{"since": 0}'):
    port = panel.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, body if method == "POST" else None,
                 {"Host": host or f"127.0.0.1:{port}", "Authorization": f"Bearer {panel.key if key is None else key}"})
    answer = conn.getresponse()
    text = answer.read().decode()
    conn.close()
    return answer, text


def test_shows_traffic_and_alerts(serve, log):
    answer, text = ask(serve(log))
    data = json.loads(text)
    assert answer.status == 200 and data["parsed"] == 2 and [x["hit"] for x in data["lines"]] == [False, True]
    assert {a["ip"] for a in data["alerts"]} == {"192.0.2.9"} and data["alert_count"] == len(data["alerts"])


def test_only_this_machine_and_only_with_the_key(serve, log):
    panel = serve(log)
    assert panel.server_address[0] == "127.0.0.1"
    for key in ("", "wrong", panel.key[:-1], "é"):
        answer, text = ask(panel, key=key)
        assert answer.status == 401 and "192.0.2" not in text
    answer, text = ask(panel, host="evil.example")
    assert answer.status == 403 and "192.0.2" not in text
    assert ask(panel, "GET", "/", host="evil.example")[0].status == 403


def test_nothing_is_read_before_the_button(serve, log):
    panel = serve(log)
    answer, text = ask(panel, "GET", "/")
    assert answer.status == 200 and panel.traffic._file is None
    assert panel.key not in text and "{nonce}" not in text
    assert "'nonce-" in answer.headers["Content-Security-Policy"] and answer.headers["Cache-Control"] == "no-store"


def test_key_changes_and_stays_out_of_requests(log):
    with Panel(str(log)) as a, Panel(str(log)) as b:
        assert a.key != b.key and a.url.endswith("/#" + a.key)


@pytest.mark.parametrize("body", ["", "x", "[]", "{}", '{"since": "1"}', '{"since": 0, "x": "' + "a" * 2000 + '"}'])
def test_bad_requests(serve, log, body):
    assert ask(serve(log), body=body)[0].status == 400


def test_says_when_there_is_no_log(serve, tmp_path):
    assert json.loads(ask(serve(None))[1])["error"] == "no_log"
    assert json.loads(ask(serve(tmp_path / "gone.log"))[1])["error"] == "unreadable"


def test_only_new_lines_and_half_lines_wait(log):
    traffic = Traffic(str(log))
    last = traffic.since(0)["last"]
    with open(log, "a") as fh:
        fh.write(OK + BAD[:40])
        fh.flush()
        assert len(traffic.since(last)["lines"]) == 1
        fh.write(BAD[40:])
    assert [x["n"] for x in traffic.since(last)["lines"]] == [3, 4]
    assert len(traffic.since(0)["lines"]) == 4         # a second tab sees everything
    traffic.close()


@pytest.mark.skipif(os.name == "nt", reason="an open log cannot be renamed there")
def test_rotation(log):
    traffic = Traffic(str(log))
    traffic.since(0)
    with open(log, "a") as fh:
        fh.write(OK)
    log.rename(log.with_suffix(".1"))
    log.write_text(OK + OK)
    assert traffic.since(0)["last"] == 5
    traffic.close()


def test_long_log_is_read_from_near_its_end(log, monkeypatch):
    monkeypatch.setattr(module, "_FIRST_READ", len(OK) * 3 + 5)
    log.write_text(OK * 50)
    data = Traffic(str(log)).since(0)
    assert data["partial"] and data["parsed"] == 3 and not data["unparsed"]


def test_find_log(log, tmp_path):
    assert find_log([str(tmp_path / "no"), str(log)]) == str(log)
    assert find_log([str(tmp_path / "no")]) is None
