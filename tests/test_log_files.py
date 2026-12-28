"""Rotated and compressed logs are read as one, in the order of time."""
import bz2
import gzip
import io
import json
import lzma
import os
import threading
import tracemalloc

import pytest

from sentineld import LogAnalyzer, log_files
from sentineld.blocklist import Blocklist
from sentineld.cli import main
from sentineld.log_files import LogFiles

ATTACK = "/?id=1'+union+select+1,2--"
IIS = "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status\n"


def line(hour, path="/", ip="8.8.4.4", day=24, zone="+0000"):
    return f'{ip} - - [{day}/Dec/2026:{hour:02d}:00:00 {zone}] "GET {path} HTTP/1.1" 200 5 "-" "Moz X"\n'


def paths(names, **limits):
    logs = LogFiles([str(n) for n in names], **limits)
    return [ev and ev.path for ev in logs.events(LogAnalyzer().parser)], logs.problems


@pytest.fixture
def rotated(tmp_path):
    (tmp_path / "access.log").write_text(line(9, "/7") + line(10, "/8"))
    (tmp_path / "access.log.1").write_text(line(7, "/5") + line(8, "/6"))
    (tmp_path / "access.log.2.gz").write_bytes(gzip.compress((line(5, "/3") + line(6, "/4")).encode()))
    (tmp_path / "access.log.10.xz").write_bytes(lzma.compress(line(4, "/2").encode()))
    (tmp_path / "access.log.11.bz2").write_bytes(bz2.compress(line(3, "/1").encode()))
    return tmp_path


def test_order_is_that_of_time_whatever_the_order_of_names(rotated):
    names = sorted(rotated.iterdir())
    expected = [f"/{i}" for i in range(1, 9)]
    assert paths(names) == (expected, []) and paths(reversed(names)) == (expected, [])


def test_patterns_and_repeated_names(rotated):
    assert len(paths([rotated / "access.log*", rotated / "access.log", rotated / "access.log.?"])[0]) == 8
    with pytest.raises(FileNotFoundError):
        paths([rotated / "nothing*"])
    odd = rotated / "a[1].log"
    odd.write_text(line(1, "/odd"))
    assert paths([odd])[0] == ["/odd"]              # a real name comes before a pattern


def test_logs_written_at_the_same_time_are_merged(tmp_path):
    a, b, late = tmp_path / "a", tmp_path / "b", tmp_path / "late"
    a.write_text(line(1, "/1") + line(3, "/3") + "unknown\n" + line(6, "/6"))
    b.write_text(line(4, "/2", zone="+0200") + line(4, "/4") + line(5, "/5"))   # 04:00 +0200 is 02:00
    late.write_text(line(1, "/7", day=25))
    assert paths([late, b, a])[0] == ["/1", "/2", "/3", None, "/4", "/5", "/6", "/7"]


def test_merging_opens_only_the_files_in_use(tmp_path, monkeypatch):
    for day in range(1, 29):
        (tmp_path / f"{day}.log").write_text(line(1, day=f"{day:02d}") + line(2, day=f"{day:02d}"))
    logs = LogFiles([str(tmp_path / "*.log")])
    now, most = 0, 0
    real = logs._events

    def counted(path, parse):
        nonlocal now, most
        now += 1
        most = max(most, now)
        try:
            yield from real(path, parse)
        finally:
            now -= 1
    monkeypatch.setattr(logs, "_events", counted)
    assert len(list(logs.events(LogAnalyzer().parser))) == 56 and most <= 2


def test_logs_without_times_go_by_their_numbers(tmp_path):
    names = ["access.log", "access.log.1", "access.log.2.gz", "access.log.10.gz"]
    for name in names:
        (tmp_path / name).write_text(line(1, "/" + name).replace("Dec", "none"))
    assert paths(tmp_path / n for n in names)[0] == ["/" + n for n in reversed(names)]


def test_columns_of_one_log_say_nothing_about_another(tmp_path):
    (tmp_path / "a").write_text(IIS + "2026-12-24 01:00:00 8.8.4.4 GET /a - 200\n2026-12-24 05:00:00 8.8.4.4 GET /c - 200\n")
    (tmp_path / "b").write_text(IIS.replace("c-ip cs-method", "cs-method c-ip") + "2026-12-24 02:00:00 GET 8.8.4.4 /b - 200\n" + "\0" * 5000)
    assert paths([tmp_path / "a", tmp_path / "b"])[0] == ["/a", "/b", "/c"]


@pytest.mark.parametrize("pack", [gzip.compress, bz2.compress, lzma.compress])
def test_joined_archives_and_damaged_ones(tmp_path, pack):
    log = tmp_path / "x.log"                        # the name does not say that it is compressed
    log.write_bytes(pack(line(1, "/1").encode()) + pack(line(2, "/2").encode()))
    assert paths([log]) == (["/1", "/2"], [])
    whole = pack("".join(line(i % 24, f"/{os.urandom(20).hex()}") for i in range(4000)).encode())
    log.write_bytes(whole[:len(whole) // 2])
    read, problems = paths([log])
    assert len(problems) == 1 and "damaged or incomplete" in problems[0]
    if pack is not bz2.compress:                    # its blocks are large, and half a block is nothing
        assert 0 < len(read) < 4000


@pytest.mark.parametrize("pack", [gzip.compress, bz2.compress, lzma.compress])
def test_a_bomb_is_stopped_and_named(tmp_path, monkeypatch, pack):
    bomb = tmp_path / "x"
    bomb.write_bytes(pack(line(1, "/1").encode() + b"a" * 30_000_000 + b"\n" + line(2, "/2").encode()))
    tracemalloc.start()
    read, problems = paths([bomb])
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert read == ["/1", None, "/2"] and problems == [] and peak < 15_000_000
    read, problems = paths([bomb], max_size=1_000_000)
    assert read[0] == "/1" and "/2" not in read and "unpacks to more" in problems[0]
    monkeypatch.setattr(log_files, "_RATIO_FROM", 1_000_000)
    assert "unpacks to more" in paths([bomb], max_ratio=100)[1][0]


def test_an_archive_that_asks_for_much_memory_is_refused(tmp_path):
    big = tmp_path / "x.xz"
    packer = lzma.LZMACompressor(filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 16 << 20}])
    big.write_bytes(packer.compress(line(1).encode()) + packer.flush())
    assert paths([big])[1] == []
    log_files_memory, log_files._XZ_MEMORY = log_files._XZ_MEMORY, 1 << 20
    try:
        assert paths([big])[1]
    finally:
        log_files._XZ_MEMORY = log_files_memory


def test_block_list_and_analyzer_get_the_same(rotated):
    (rotated / "access.log.3").write_text(line(2, ATTACK) * 3 + "unknown\n" + "\0" * 10)
    blocklist = Blocklist()
    blocklist.feed_events(LogFiles([str(rotated / "*")]).events(blocklist.analyzer.parser))
    assert [str(e.address) for e in blocklist.entries()] == ["8.8.4.4/32"]
    assert (blocklist.analyzer.parsed_lines, blocklist.analyzer.unparsed_lines) == (11, 1)
    again = Blocklist()
    again.feed([line(2, ATTACK), "unknown", "\0" * 10, "", IIS])
    assert (again.analyzer.parsed_lines, again.analyzer.unparsed_lines) == (1, 1)


def test_command_line(rotated, capsys, monkeypatch):
    (rotated / "access.log.3.gz").write_bytes(gzip.compress((line(2, ATTACK) * 3).encode()))
    names = [str(p) for p in rotated.iterdir()]
    assert main(["logs", *names, "--json"]) == 1
    assert {f["category"] for f in json.loads(capsys.readouterr().out)} == {"sqli"}
    assert main(["logs", str(rotated / "access.log*"), "--min-severity", "CRITICAL"]) in (0, 1)
    assert main(["block", *names]) == 1
    assert "8.8.4.4  # 3 of 11 requests" in capsys.readouterr().out
    assert main(["logs", *names, "--follow"]) == 2
    assert main(["logs", "-", names[0]]) == 2 and main(["logs", names[0], "-"]) == 2
    assert main(["logs", str(rotated / "none")]) == 2
    monkeypatch.setattr("sys.stdin", io.StringIO(line(2, ATTACK) * 3))
    assert main(["block", "-"]) == 1


def test_what_was_not_read_shows_in_the_exit_code(tmp_path, capsys):
    cut, new = tmp_path / "a.gz", tmp_path / "a.zst"
    cut.write_bytes(gzip.compress(line(1).encode())[:-6])
    new.write_bytes(b"\x28\xb5\x2f\xfd....")
    for command in ("logs", "block"):
        assert main([command, str(cut)]) == 2
        assert "damaged or incomplete" in capsys.readouterr().err
        assert main([command, str(new)]) == 2
        assert "zstdcat" in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX")
def test_a_pipe_is_read_once_and_alone(tmp_path):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    data = gzip.compress(line(1, "/piped").encode() * 3)
    writer = threading.Thread(target=lambda: pipe.write_bytes(data))
    writer.start()
    assert paths([pipe]) == (["/piped"] * 3, [])
    writer.join()
    (tmp_path / "b").write_text(line(1))
    with pytest.raises(ValueError, match="not an ordinary file"):
        paths([pipe, tmp_path / "b"])
