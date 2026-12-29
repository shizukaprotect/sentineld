import os

from sentineld.live import LiveAnalyzer, follow
from sentineld.panel import Traffic

LINE = '192.0.2.7 - - [25/Dec/2026:07:00:{:02} +0300] "GET {} HTTP/1.1" 200 10 "-" "Mozilla/5.0 (X11) Firefox/146.0"\n'


def watch(log, steps):
    """What follow() yields when each of *steps* happens as soon as there is nothing left to read."""
    steps, idle = list(steps), []

    def stop():
        if steps:
            steps.pop(0)()
            return False
        idle.append(1)
        return len(idle) > 3
    return list(follow(str(log), poll=0.001, stop=stop))


def test_lines_written_to_the_old_file_during_a_rotation_are_kept(tmp_path):
    log = tmp_path / "access.log"
    log.write_text("before\n")
    with open(log, "a") as server, open(tmp_path / "keep", "w") as reopened:
        def write(fh, text):
            fh.write(text)
            fh.flush()

        def rotate():
            os.rename(log, tmp_path / "access.log.1")
            os.rename(tmp_path / "keep", log)

        def last_words():                       # both files grow before the next look
            write(server, "late\n")
            write(reopened, "new\n")
        got = watch(log, [lambda: write(server, "one\n"), rotate, lambda: write(server, "two\n"),
                          last_words, lambda: write(reopened, "newer\n")])
    assert got == ["one", "two", "late", "new", "newer"]


def test_a_half_line_at_the_end_of_the_old_file_stays_separate(tmp_path):
    log = tmp_path / "access.log"
    log.write_text("")

    def rotate():
        os.rename(log, tmp_path / "access.log.1")
        log.write_text("new\n")
    assert watch(log, [lambda: log.write_text("ha"), rotate]) == ["ha", "new"]


def test_a_log_that_is_missing_for_a_while(tmp_path):
    log = tmp_path / "access.log"
    log.write_text("")
    assert watch(log, [log.unlink, lambda: None, lambda: log.write_text("back\n")]) == ["back"]


def test_the_panel_stays_with_the_old_file_too(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(LINE.format(0, "/a"))
    traffic = Traffic(str(log))
    assert traffic.since(0)["last"] == 1
    with open(log, "a") as server:
        os.rename(log, tmp_path / "access.log.1")
        log.write_text("")
        assert traffic.since(0)["last"] == 1
        server.write(LINE.format(1, "/late"))
    log.write_text(LINE.format(2, "/new"))
    assert [x["text"].split()[6] for x in traffic.since(0)["lines"]] == ["/a", "/late", "/new"]
    traffic.close()


def test_one_address_cannot_fill_the_memory():
    live = LiveAnalyzer(burst_threshold=20)
    found = [a["technique"] for i in range(300) for a in live.feed(LINE.format(i // 10, f"/{i}" + "a" * 3000))]
    state = live._analyzer._state["192.0.2.7"]
    assert len(state.times) == 20 and all(isinstance(p, int) for p in state.paths) and len(state.paths) == 300
    assert sorted(found) == ["path_enumeration", "request_burst"]


def test_a_burst_needs_the_whole_number_within_the_window():
    live = LiveAnalyzer(burst_threshold=3, burst_window_seconds=10)
    seen = [[a["technique"] for a in live.feed(LINE.format(s, "/"))] for s in (0, 1, 20, 21, 32, 33, 34)]
    assert [i for i, names in enumerate(seen) if "request_burst" in names] == [6]


def test_it_can_be_stopped_right_after_the_heading(tmp_path):
    log = tmp_path / "u_ex.log"
    log.write_text("#Fields: date time c-ip cs-method cs-uri-stem sc-status\n")
    lines = follow(str(log))
    assert next(lines).startswith("#Fields:")
    lines.close()
