"""
Made-up access logs of sites that people log in to, with and without password guessing.

    python -m tests.login_traffic [RUNS [live]]     # how many logs led to a finding; live: as with --follow

All of it is synthetic: the sizes, habits and delays below are assumptions about real sites, not
measurements of them, so the numbers tell whether the rules do what they were made for and no more.
"""
from __future__ import annotations

import random
import sys
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, NamedTuple

from sentineld import LogAnalyzer, LogEvent

START = datetime(2026, 12, 1, 6, tzinfo=timezone.utc)
BROWSERS = [f"Mozilla/5.0 (X11) Browser/{n}.0" for n in range(120, 130)]
SCRIPT = "Mozilla/5.0 (Windows NT 10.0) Browser/99.0"
MINUTE, HOUR, DAY = 60.0, 3600.0, 86_400.0


class Site(NamedTuple):
    path: str
    wrong: tuple            # status, size, how much the size varies
    right: tuple
    back: bool = False      # a wrong password leads back to the login page
    pages: bool = True      # the site's other pages are in this log
    after: bool = True      # what people do once they are in, too


SITES = {
    "form again, 200": Site("/login", (200, 4390, 25), (302, 0, 0)),
    "back to login, 302": Site("/users/sign_in", (302, 0, 0), (302, 0, 0), back=True),
    "JSON, 200 both ways": Site("/api/login", (200, 47, 0), (200, 912, 6)),
    "JSON, no sizes": Site("/api/v1/auth/login", (200, 0, 0), (200, 0, 0)),
    "JSON, 422": Site("/api/login", (422, 61, 0), (200, 912, 6)),
    "JSON, 401": Site("/api/login", (401, 61, 0), (200, 912, 6)),
    "GraphQL, named in the URL": Site("/graphql?op=LoginMutation", (200, 118, 0), (200, 803, 6)),
    "login service only": Site("/auth/login", (200, 47, 0), (200, 912, 6), pages=False, after=False),
    "app on another host": Site("/login", (200, 47, 0), (200, 912, 6), after=False),
}


class Traffic:
    def __init__(self, site: Site, seed: int):
        self.site, self.r, self.events = site, random.Random(seed), []

    def ask(self, ip, at, method, path, status, size=0, agent=BROWSERS[0]):
        self.events.append(LogEvent(ip, START + timedelta(seconds=int(at)), method, path, status, size, ua=agent))

    def post(self, ip, at, good, agent):
        status, size, spread = self.site.right if good else self.site.wrong
        self.ask(ip, at, "POST", self.site.path, status, size + self.r.randint(-spread, spread), agent)

    def form(self, ip, at, agent):
        self.ask(ip, at, "GET", self.site.path.partition("?")[0], 200, 4310 + self.r.randint(-15, 15), agent)

    def login(self, ip, at, agent=None, wrong=None, gives_up=False):
        """A person: opens the form, mistypes now and then, tries again, goes on. Returns when."""
        r, agent = self.r, agent or self.r.choice(BROWSERS)
        if self.site.pages:
            self.ask(ip, at, "GET", "/", 200, 9000, agent)
            self.ask(ip, at + 1, "GET", "/app.css", r.choice((200, 304)), 0, agent)
            at += r.uniform(3, 20)
            self.form(ip, at, agent)
        at += r.uniform(4, 30)
        wrong = r.choices((0, 1, 2, 3), (84, 11, 4, 1))[0] if wrong is None else wrong
        for _ in range(wrong):
            self.post(ip, at, False, agent)
            if self.site.back:
                self.form(ip, at + r.random(), agent)
            at += r.uniform(5, 40)
        if gives_up:
            return at
        self.post(ip, at, True, agent)
        if self.site.after:
            for path in r.choices(("/account", "/orders", "/api/me", "/", "/help"), k=r.randint(2, 8)):
                at += r.uniform(1, 25) if path != "/account" else 1
                self.ask(ip, at, "GET", path, 200, r.randint(300, 20_000), agent)
        return at

    def members(self, days, each_day, visitors):
        """People from everywhere; one in 40 never gets in. Visitors do not log in."""
        for i in range(days * each_day):
            self.login(f"198.18.{i // 250}.{i % 250}", self.r.uniform(0, days * DAY), wrong=None if i % 40 else 2, gives_up=i % 40 == 0)
        if self.site.pages:
            for i in range(days * visitors):
                self.ask(f"198.19.{i // 250}.{i % 250}", self.r.uniform(0, days * DAY), "GET", self.r.choice(("/", "/news", "/help")), 200, 9000)

    def result(self) -> List[LogEvent]:
        return sorted(self.events, key=lambda e: e.time)


# -- guessing --------------------------------------------------------------------------- #

def guess(t: Traffic, ip="203.0.113.5", tries=60, every=5.0, start=9 * HOUR, form=False, page=False, jitter=.4):
    at = start
    for _ in range(tries):
        if form:                                # for the token in it
            t.form(ip, at - 1, SCRIPT)
        t.post(ip, at, False, SCRIPT)
        if page:                                # to look like a visitor
            t.ask(ip, at + 1, "GET", "/", 200, 9000, SCRIPT)
        at += max(1, every * t.r.uniform(1 - jitter, 1 + jitter))


def spread(t: Traffic, addresses=80, over=3 * HOUR, start=9 * HOUR, each=1):
    for i in range(addresses):
        for _ in range(each):
            t.post(f"203.0.{113 + i // 250}.{i % 250}", start + t.r.uniform(0, over), False, SCRIPT)


ATTACKS: Dict[str, Callable[[Traffic], None]] = {
    "one address, every 5 s": lambda t: guess(t),
    "one address, 2 a second": lambda t: guess(t, tries=200, every=.5),
    "one address, every 10 min": lambda t: guess(t, tries=70, every=600),
    "fetches the form each time": lambda t: guess(t, tries=60, every=60, form=True),
    "opens a page each time": lambda t: guess(t, tries=60, every=60, page=True),
    "4 a day for 10 days": lambda t: guess(t, tries=40, every=6 * HOUR, start=HOUR),
    "80 addresses, one try each": lambda t: spread(t),
    "80 addresses, 3 tries each": lambda t: spread(t, each=3),
    "80 addresses over 10 days": lambda t: spread(t, over=10 * DAY, start=0),
}


# -- harmless --------------------------------------------------------------------------- #

def office(t: Traffic, people=60, ip="192.0.2.10", agent=None, days=5, within=2 * HOUR):
    for day in range(days):
        for _ in range(people):
            t.login(ip, day * DAY + 2 * HOUR + t.r.uniform(0, within), agent)


def forgetful(t: Traffic):
    for day in range(10):
        t.login("192.0.2.20", day * DAY + t.r.uniform(0, 10 * HOUR), BROWSERS[1], wrong=t.r.randint(2, 6))


def monitoring(t: Traffic):
    for i in range(3 * 288):
        t.post("192.0.2.30", i * 300, True, "uptime-check/2")


def refreshing(t: Traffic):
    for user in range(20):
        for i in range(60):
            for path in ("/oauth/token", "/login/refresh", "/auth/refresh"):
                t.ask(f"192.0.2.{user}", user * 40 + i * 900, "POST", path, 200, 640, BROWSERS[2])


def resetting(t: Traffic):
    for i in range(60):
        for path in ("/password/reset", "/login/forgot", "/users/password"):
            t.ask("192.0.2.40", i * 200 + t.r.uniform(0, 99), "POST", path, 200, 4300, BROWSERS[3])


def native_app(t: Traffic):
    """Its other requests go to another host."""
    for i in range(300):
        t.post(f"192.0.3.{i % 250}", t.r.uniform(0, 2 * DAY), t.r.random() > .1, f"ShopApp/{i % 7}")


HARMLESS: Dict[str, Callable[[Traffic], None]] = {
    "nobody but members": lambda t: None,
    "office of 60": office,
    "class of 30, same browser, in 2 min": lambda t: office(t, 30, agent=BROWSERS[4], within=120),
    "mobile network, 400 a day": lambda t: office(t, 400, days=2, within=14 * HOUR),
    "forgets the password daily": forgetful,
    "monitoring check every 5 min": monitoring,
    "tokens refreshed": refreshing,
    "password reset forms": resetting,
    "native app": native_app,
}


# Logins and visitors a day.
SIZES = {"no members": (0, 40), "small": (8, 40), "medium": (60, 120), "big": (400, 800)}


def fits(site: str, name: str) -> bool:
    """Only a browser is sent to another page after logging in."""
    return name != "native app" or SITES[site].right[0] == 200


def judge(site: str, act: Callable[[Traffic], None], seed: int, size: str = "medium", live: bool = False) -> str:
    """MEDIUM, LOW or "" for what is inferred from the answers; "refused" if only the older rule spoke,
    which counts the status 401 and 403."""
    t = Traffic(SITES[site], seed)
    t.members(11, *SIZES[size])
    act(t)
    analyzer = LogAnalyzer()
    found = [f for ev in t.result() for f in analyzer._check_logins(ev)]     # the other checks only cost time here
    if not live:                                # the whole log is known, so earlier attempts can be judged anew
        found += analyzer.late_logins()
    inferred = [f.severity for f in found if f.technique.startswith("likely_")]
    return max(inferred).name if inferred else "refused" if found else ""


def main(runs: int, live: bool) -> None:
    for title, acts in (("guessing", ATTACKS), ("harmless", HARMLESS)):
        for site in SITES:
            print(f"\n{title + ', ' + site:46}" + "".join(f"{size:>14}" for size in SIZES))
            for name, act in ((n, a) for n, a in acts.items() if fits(site, n)):
                cells = []
                for size in SIZES:
                    got = [judge(site, act, 1000 + i, size, live) for i in range(runs)]
                    cells.append(f"{got.count('MEDIUM')}/{runs}" + "".join(
                        f" +{got.count(kind)}{mark}" for kind, mark in (("LOW", "L"), ("refused", "R")) if kind in got))
                print(f"  {name:44}" + "".join(f"{cell:>14}" for cell in cells))
    print("\nLogs with a finding of MEDIUM; +L: LOW only; +R: found by counting the status 401.")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 3, "live" in sys.argv[2:])
