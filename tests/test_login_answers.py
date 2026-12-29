"""Password guessing where the status does not say that a password was wrong, or where it is slow."""
import json
from datetime import timedelta

import pytest

from sentineld import LogAnalyzer, LogEvent, Severity
from sentineld.blocklist import Blocklist
from sentineld.cli import main
from sentineld.html_report import Report
from sentineld.live import LiveAnalyzer
from sentineld.login_answers import _MAX_ANSWERS, _MAX_PAGES, AnswerWatch, login_page
from sentineld.report_text import TEXT
from tests.login_traffic import ATTACKS, HARMLESS, SITES, START, Traffic, fits, guess, judge

GUESSER = "203.0.113.5"

# What the log does not tell apart. If one of these is found one day, take it off the list.
MISSED = {(site, "80 addresses over 10 days") for site in SITES} | {
    ("back to login, 302", "opens a page each time"), ("JSON, no sizes", "opens a page each time"),
    ("JSON, no sizes", "80 addresses, one try each"), ("JSON, no sizes", "80 addresses, 3 tries each"),
}


@pytest.mark.parametrize("site", SITES)
def test_guessing_in_synthetic_traffic(site):
    missed = {(site, name) for name, act in ATTACKS.items() if judge(site, act, 7) not in ("MEDIUM", "refused")}
    assert missed == {m for m in MISSED if m[0] == site}


@pytest.mark.parametrize("site", SITES)
def test_harmless_synthetic_traffic(site):
    alarms = {name: judge(site, act, 7) for name, act in HARMLESS.items() if fits(site, name)}
    assert "MEDIUM" not in alarms.values()
    # Nothing in a log tells a check that logs in every 5 minutes from a patient guesser.
    assert {name for name, found in alarms.items() if found == "LOW"} <= {"monitoring check every 5 min"}


@pytest.mark.parametrize("path, page", [
    ("/login", "/login"), ("/Users/Sign_In/?next=/", "/users/sign_in"), ("/doLogin.action", "/dologin.action"),
    ("/j_security_check", "/j_security_check"), ("/admin/login", "/admin/login"), ("/login/submit", "/login/submit"),
    ("/account/logon", "/account/logon"), ("/graphql?operationName=SignInUser", "/graphql?login"), ("/session", "/session"),
    ("/graphql", None), ("/graphql?operationName=Orders", None), ("/login/refresh", None), ("/login/forgot", None),
    ("/oauth/token", None), ("/wp-login.php?action=lostpassword", None), ("/blog/login-tips", None), ("/loginhelp", None),
    ("/login/oauth/access_token", None), ("/logout", None), ("/admin/", None),
])
def test_login_pages(path, page):
    assert (login_page(path) or (None,))[0] == page


def post(at, ip=GUESSER, status=200, size=4400, path="/login", method="POST", ua="Mozilla/5.0 X"):
    return LogEvent(ip, START + timedelta(seconds=at), method, path, status, size, ua=ua)


def feed(events, **options):
    a = LogAnalyzer(**options)
    return [f for ev in events for f in a.feed_event(ev) if f.category == "auth"]


FORM = post(0, "192.0.2.9", 200, 4310, method="GET")


def test_the_finding_does_not_claim_to_know():
    found = feed([FORM, *(post(60 * i) for i in range(40))])
    assert [(f.technique, f.severity, f.tags) for f in found] == [("likely_password_guessing", Severity.MEDIUM, [f"ip:{GUESSER}"])]
    assert "looks like password guessing" in found[0].description and "status 200 with about 4400 bytes" in found[0].description


@pytest.mark.parametrize("status", [400, 422, 429])
def test_other_refusals(status):
    assert [f.technique for f in feed(post(9 * i, status=status) for i in range(25))] == ["likely_password_guessing"]


def test_refusals_by_status_are_reported_once_and_under_the_old_name():
    assert [f.technique for f in feed(post(9 * i, status=401) for i in range(60))] == ["password_guessing"]
    assert [f.technique for f in feed(post(i, f"198.51.100.{i}", 401) for i in range(120))] == ["credential_spray"]


def test_slow_guessing_over_days():
    twice_a_day = [post(43_200 * i + 977 * (i % 5), status=401) for i in range(28)]
    found = feed(twice_a_day)
    assert [(f.technique, f.severity) for f in found] == [("likely_password_guessing", Severity.MEDIUM)]
    assert "14 days" in found[0].description
    assert feed(post(86_400 * i, status=401) for i in range(60)) == []           # the limit: one a day


def test_joined_logs_do_not_add_up():
    day = [post(3 * 3600 * i, status=401) for i in range(7)]
    assert [f for f in feed(day * 6) if f.technique.startswith("likely_")] == []


def test_live_silences_do_not_reset_the_count():
    live = LiveAnalyzer(idle_after=60)
    line = '{{"ip":"{}","time":{},"method":"POST","path":"/login","status":422,"size":61}}'
    alerts = [a for i in range(25) for a in live.feed(line.format(GUESSER, START.timestamp() + i * 7 * 3600))]
    assert [(a["technique"], a["ip"]) for a in alerts] == [("likely_password_guessing", GUESSER)]


def test_an_answer_is_judged_anew_at_the_end_of_the_log():
    """The guessing comes first, and only the members who come later show what its answer means."""
    t = Traffic(SITES["JSON, 200 both ways"], 3)
    guess(t, tries=30, every=60, start=0, form=True)
    for i in range(200):
        t.login(f"198.18.0.{i}", 86_400 + 300 * i, wrong=i % 4 == 0)
    a = LogAnalyzer()
    assert not [f for ev in t.result() for f in a.feed_event(ev) if f.category == "auth"]
    for _ in range(2):
        assert [(f.technique, f.where) for f in a.summary()] == [("likely_password_guessing", GUESSER)]


def test_one_address_cannot_teach_what_an_answer_means():
    """It gets the refusal and opens a page each time; that is one vote."""
    t = Traffic(SITES["JSON, 200 both ways"], 4)
    guess(t, "203.0.113.77", tries=400, every=30, start=0, page=True)
    t.members(3, 60, 100)
    guess(t, start=2 * 86_400, tries=40)
    a = LogAnalyzer()
    for ev in t.result():
        a.feed_event(ev)
    assert {f.where for f in a.summary() if f.technique == "likely_password_guessing"} == {"203.0.113.77", GUESSER}


def test_a_flood_neither_grows_the_memory_nor_hides_a_guesser():
    watch, now, found = AnswerWatch(max_clients=200), 0.0, []
    watch.feed("form", now, "GET", "/login", 200, 4310)
    for i in range(20_000):
        now += 1
        watch.feed(f"flood{i}", now, "POST", f"/x{i}/login" if i % 2 else "/login", 200, i)
        if i % 50 == 0:
            found += [g for g in watch.feed(GUESSER, now, "POST", "/login", 200, 4400) if not g.addresses]
        assert len(watch._clients) <= 200 and len(watch._pages) <= _MAX_PAGES
    assert [g.severity for g in found] == [Severity.MEDIUM]
    assert all(len(p.answers) <= _MAX_ANSWERS and p.learned <= set(p.answers) for p in watch._pages.values())


def log_line(ev):
    return f'{ev.ip} - - [{ev.time:%d/%b/%Y:%H:%M:%S} +0000] "{ev.method} {ev.path} HTTP/1.1" {ev.status} {ev.size} "-" "{ev.ua}"'


def test_command_line_and_ignoring(tmp_path, capsys):
    log = tmp_path / "log"
    log.write_text("\n".join(log_line(ev) for ev in [FORM, *(post(60 * i) for i in range(30))]))
    assert main(["logs", str(log), "--json", "--min-severity", "MEDIUM"]) == 1
    assert [f["technique"] for f in json.loads(capsys.readouterr().out)] == ["likely_password_guessing"]
    assert main(["logs", str(log), "--min-severity", "MEDIUM", "--ignore", "auth/likely_password_guessing"]) == 0


def test_block_lists_what_looks_like_guessing_and_holds_what_may_be_a_check():
    b = Blocklist()
    b.feed(log_line(ev) for ev in [post(0, "9.9.9.9", 200, 4310, method="GET"), *(post(60 * i, "8.8.4.4") for i in range(30))])
    assert [(str(e.address), e.kinds) for e in b.entries()] == [("8.8.4.4/32", ["likely password guessing"])]
    b = Blocklist()
    visitors = [post(i, f"9.9.9.{i}", path="/", method="GET") for i in range(30)]
    b.feed(log_line(ev) for ev in [*visitors, *(post(300 * i, "8.8.4.4", size=912) for i in range(30))])
    assert b.entries() == [] and "monitoring check" in b.held()[0].reason


@pytest.mark.parametrize("language, words", [("en", "probably guessed passwords"), ("tr", "büyük olasılıkla parola denedi")])
def test_html_report(language, words):
    report = Report()
    a = LogAnalyzer(observer=report.see)
    for ev in [FORM, *(post(60 * i) for i in range(30))]:
        a.feed_event(ev)
    report.add_totals(a.summary())
    page = report.html(language)
    assert words in page and GUESSER in page and TEXT[language]["clean_head"] not in page
