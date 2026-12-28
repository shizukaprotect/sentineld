"""The HTML report: right numbers, plain words, and nothing a stranger wrote may become markup."""
import base64
import gzip
import hashlib
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser

import pytest

from sentineld import IgnoreList, LogAnalyzer, LogEvent, Severity
from sentineld.cli import main
from sentineld.html_report import Report, is_report, visible
from sentineld.report_text import CLASSES, CSS, SIGNS, TEXT

START = datetime(2026, 12, 21, 10, tzinfo=timezone(timedelta(hours=3)))
SQLI = "/item?id=1'+union+select+1,2--"
NAUGHTY = "/?q=<script>alert(1)</script>\"'&\u202e\u061c\u200b\x1b\U000e0041"


def request(minutes=0, path="/", ip="192.0.2.1", status=200, method="GET", ua="Moz X", referer=""):
    time = None if minutes is None else START + timedelta(minutes=minutes)
    return LogEvent(ip, time, method, path, status, 0, referer, ua)


def report_of(events, level=Severity.MEDIUM, **options):
    report = Report(level)
    analyzer = LogAnalyzer(observer=report.see, **options)
    for ev in events:
        analyzer.feed_event(ev)
    report.add_totals(analyzer.summary())
    return report


class Reader(HTMLParser):
    """Collects the tags, and complains about one that is not closed."""
    EMPTY = {"meta", "br", "rect"}

    def __init__(self, page):
        super().__init__()
        self.tags, self.words, self.open = [], [], []
        self.feed(page)
        self.close()
        assert self.open == []
        self.text = re.sub(r"\s+", " ", " ".join(self.words))

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag not in self.EMPTY:
            self.open.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_endtag(self, tag):
        assert self.open.pop() == tag

    def handle_data(self, data):
        self.words.append(data)


MIXED = [request(i, "/a", ip=f"192.0.2.{i}") for i in range(20)] + [
    request(30, SQLI, "198.51.100.1"), request(31, SQLI, "198.51.100.1", 500), request(32, "/", "198.51.100.1"),
    request(40, "/.env", "198.51.100.2", 404), request(41, "/.env", "198.51.100.2"),
    *(request(50 + i, "/login", "198.51.100.3", 401, "POST") for i in range(25)), request(90, "/login", "198.51.100.3", 302, "POST"),
    request(95, "/", "198.51.100.4", ua="sqlmap/1.8")]


def test_numbers_and_words():
    text = Reader(report_of(MIXED).html()).text
    for part in ("52 requests", "24 addresses", "4 attack attempts", "2 addresses attacking", "2 answered with success",
                 "21 Dec 2026 10:00 to 21 Dec 2026 11:35 (times in UTC+03:00)", "2 of 3 requests", "1 success, 1 server error",
                 "SQL injection", "Access to private files", "yes, 1", "Attack tool: sqlmap"):
        assert part in text, part
    first = text[text.index("Look at these first"):text.index("When it happened")]
    assert "GET /.env" in first and "GET /item" in first         # a file that was delivered counts as serious


def test_turkish():
    page = report_of(MIXED).html("tr")
    text = Reader(page).text
    assert '<html lang="tr">' in page
    for part in ("Saldırı denemeleri bulundu", "21 Ara 2026", "3 isteğin 2 tanesi", "SQL enjeksiyonu", "evet, 1", "Saldırı aracı: sqlmap"):
        assert part in text, part
    assert "attack" not in text.lower()
    with pytest.raises(ValueError):
        report_of([]).html("xx")


def test_both_languages_say_the_same():
    def holes(text):
        return sorted(h or str(i) for i, h in enumerate(re.findall(r"{(\d?)}", text)))
    assert TEXT["en"].keys() == TEXT["tr"].keys()
    assert all(holes(TEXT["en"][key]) == holes(TEXT["tr"][key]) for key in TEXT["en"])
    assert all(set(texts) == {"en", "tr"} for texts in (*CLASSES.values(), *SIGNS.values()))


@pytest.mark.parametrize("events, words", [
    ([], "No requests"), ([request()], "No sign of an attack"), ([request(ua="sqlmap/1")], "No attack, but unusual visitors"),
    ([request(path=SQLI, status=404)], "None of them was answered with success"),
    ([request(None, SQLI)], "the log holds no times"),
])
def test_verdicts(events, words):
    assert words in Reader(report_of(events).html()).text


def test_what_a_client_wrote_never_becomes_markup():
    events = [request(i, NAUGHTY, ip) for i, ip in enumerate(["192.0.2.1", "<b>host</b>\u202e"])]
    events += [request(3, ua=NAUGHTY), request(4, referer="http://x/" + NAUGHTY), request(5, NAUGHTY[4:], method="<i>")]
    page = report_of(events).html(ignored={"<u>\u202e": 1})
    reader = Reader(page)
    assert {tag for tag, _ in reader.tags}.isdisjoint({"script", "u", "img", "link", "iframe", "object", "form", "base"})
    assert "<b>host" not in page and "<i> " not in page and "&lt;script&gt;" in page and "\\u{202e}" in page
    assert not re.search("[\u061c\u200b\u202a-\u202e\u2066-\u2069\x1b\U000e0000-\U000e007f]", page)
    for tag, attributes in reader.tags:
        assert not any(name.startswith("on") or name in ("src", "style", "action") for name in attributes), tag
        assert attributes.get("href", "#").startswith("#")


def test_nothing_is_loaded_and_only_its_own_style_is_allowed():
    page = report_of(MIXED).html()
    style = re.search(r"<style>(.*?)</style>", page, re.DOTALL)[1]
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    policy = next(a["content"] for _, a in Reader(page).tags if a.get("http-equiv") == "Content-Security-Policy")
    assert policy == f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    assert "url(" not in CSS and "@import" not in CSS


def test_values_are_cut_and_marks_do_not_pile_up():
    assert visible("a" * 500) == "a" * 160 + "…"
    assert visible("e\u0301") == "é" and visible("x" + "\u0336" * 3) == "x\u0336\\u{336}\\u{336}"


def test_size_and_memory_do_not_grow_with_the_log():
    report = Report()
    finding = LogAnalyzer().feed_event(request(path=SQLI))
    for i in range(20_000):
        report.see(request(i, f"/{i}/" + "<" * 5000, f"198.51.{i // 250}.{i % 250}"), finding)
    assert len(report._pages) <= 5001 and len(report._first) <= 5001 and len(report._steps) <= 3000
    page = report.html()
    assert len(page) < 300_000 and "rare ones were not counted" in page
    assert "25 of 20,000 addresses" in page and "25 of 20.000" not in page


def test_timeline_adds_up_whatever_the_period():
    for gap in (0.01, 1, 60, 60 * 24 * 30):
        report = report_of([request(i * gap, SQLI if i % 5 == 0 else "/") for i in range(100)])
        page = report.html()
        assert sum(n for n, _ in report._steps.values()) == 100 and sum(n for _, n in report._steps.values()) == 20
        assert 2 <= page.count("<g>") <= 96
    odd = report_of([request(), LogEvent("192.0.2.1", datetime(1, 1, 1, tzinfo=timezone.utc), "GET", "/", 200, 0, ua="Moz X")])
    assert "missing from the timeline: 1" in odd.html("en")


def test_weak_signs_are_only_counted_and_the_level_can_be_raised():
    weak = [request(ua="curl/8")]
    assert any(f.severity < Severity.MEDIUM for f in LogAnalyzer().feed_event(weak[0]))
    report = report_of(weak)
    assert (report.attacks, report.weak) == (0, 1) and "weak signs only, which are not counted as attempts here: 1" in report.html()
    assert report_of(MIXED, Severity.CRITICAL).attacks < report_of(MIXED).attacks


def test_login_accepted_elsewhere_is_not_a_guessed_password():
    guesses = [request(i, "/login", status=401, method="POST") for i in range(25)]
    assert "yes, 1" not in Reader(report_of([*guesses, request(30, "/admin")]).html()).text


def test_spread_guessing_and_ignored_hits():
    many = [request(i, "/login", f"192.0.2.{i}", 401, "POST") for i in range(30)]
    assert "refused at least once: 30" in Reader(report_of(many).html()).text
    ignore = IgnoreList(["sqli/union_select", "sqli/quote_comment"])
    report = report_of([request(path=SQLI)], ignore=ignore)
    assert report.attacks == 0 and "sqli/union_select" in report.html(ignored=ignore.counts)


def test_an_unknown_class_still_has_a_name():
    report = Report()
    found = LogAnalyzer().feed_event(request(path=SQLI))
    for f in found:
        f.category = "brand_new"
    report.see(request(path=SQLI), found)
    assert "Suspicious input" in report.html()


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "access.log"
    path.write_text(f'192.0.2.1 - - [24/Dec/2026:10:00:01 +0300] "GET {SQLI} HTTP/1.1" 200 5 "-" "Moz X"\nunknown\n')
    return path


def test_command_line(log, tmp_path, capsys):
    out = tmp_path / "report.html"
    command = ["logs", str(log), "--html", str(out)]
    assert main(command) == 1
    shown = capsys.readouterr()
    assert "sqli/union_select" in shown.out and "report written to" in shown.err
    page = out.read_text(encoding="utf-8")
    assert is_report(page.encode()) and "Lines in an unknown format, which were not checked: 1." in page
    assert main([*command, "--lang", "tr"]) == 1                    # an older report is replaced
    assert '<html lang="tr">' in out.read_text(encoding="utf-8")
    assert main([*command, "--follow"]) == 2


def test_no_other_file_is_overwritten(log, tmp_path):
    before = log.read_text()
    assert main(["logs", str(log), "--html", str(log)]) == 2 and log.read_text() == before
    unread = tmp_path / "unread"
    unread.write_text("unknown\n")
    assert main(["logs", str(unread), "--html", str(tmp_path / "x.html")]) == 2     # no clean report about nothing
    assert not (tmp_path / "x.html").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="needs links")
def test_a_link_is_not_followed(log, tmp_path):
    (tmp_path / "target").write_text("")
    os.symlink(tmp_path / "target", tmp_path / "report.html")
    assert main(["logs", str(log), "--html", str(tmp_path / "report.html")]) == 2
    assert (tmp_path / "target").read_text() == ""


def test_every_class_of_attack_is_explained():
    from sentineld.ml import CATEGORY
    from sentineld.signatures import _CLASSES
    assert {name for name, _ in _CLASSES} | {CATEGORY} <= set(CLASSES)


def test_a_damaged_log_is_named(tmp_path):
    line = '192.0.2.1 - - [21/Dec/2026:10:00:00 +0300] "GET /{} HTTP/1.1" 200 5 "-" "Moz X"\n'
    whole = gzip.compress("".join(line.format(os.urandom(20).hex()) for _ in range(4000)).encode())
    damaged, page = tmp_path / "access.log.1.gz", tmp_path / "report.html"
    damaged.write_bytes(whole[:len(whole) // 2])
    assert main(["logs", str(damaged), "--html", str(page)]) == 2
    assert TEXT["en"]["partial"].format(1) in page.read_text(encoding="utf-8")
    page.unlink()
    damaged.write_bytes(whole[:15])                 # nothing was read: no report that looks clean
    assert main(["logs", str(damaged), "--html", str(page)]) == 2
    assert not page.exists()
