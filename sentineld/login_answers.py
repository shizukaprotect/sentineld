"""
Password guessing on sites whose status does not say that a password was wrong: they answer
with 200, or send the visitor back to the login page. Also guessing that is too slow for the
six hours of :mod:`~sentineld.logins`, whatever the answer.

The log holds no outcome here, so it is inferred, and the findings say "looks like". A login
attempt looks refused if

  * its status says so (400, 401, 403, 422, 429), or the visitor was sent back to the login page,
  * the answer is about as large as the login page itself, which is then shown again, or
  * other visitors who got the same answer (status and size) tried again or gave up, while
    those who got another answer went on to other pages.

It looks accepted if the address went on to another page. Apart from the answer, an address that
logs in again and again without ever opening another page is suspicious where others do so.
What cannot be told is not reported, or as LOW if a harmless program would look the same.

Memory is bounded. Addresses seen with one or two attempts are remembered apart from those with
more, so that a flood of new ones cannot push out one that has been guessing for a while.
"""

from __future__ import annotations

import re
from collections import OrderedDict, deque
from statistics import mean, pstdev
from typing import Deque, Dict, Iterator, List, NamedTuple, Optional, Set, Tuple

from .signatures import Severity

_DAY = 86_400.0
_SLOW = 14 * _DAY
_FOLLOWS = 120.0                # a page opened this soon after a login belongs to it
_BACK = 3.0                     # a browser follows a redirect at once
_VOTES = 3                      # addresses it takes to learn what an answer means
_MAX_PAGES, _MAX_ANSWERS = 200, 32

_LOGIN = re.compile(
    # /login, /users/sign_in, /doLogin.action, /login/submit ... but not /login/refresh or /login/forgot
    r"/(?:[a-z0-9]{1,30}[-_]){0,2}(?:(?:do|user|process|ajax|admin|member|customer)?(?:log[-_]?[io]n|sign[-_]?in)"
    r"(?:[-_]?(?:action|check|form|handler|page|post|process|servlet|submit|user))?"
    r"|authenticat(?:e|ion)|j_(?:spring_)?security_check"
    # Also called for other reasons than to log in.
    r"|(?P<api>auth|sessions?))(?:\.\w{1,6})?"
    r"(?:/(?:authenticate|check|local|password|post|process|submit))?/?$", re.IGNORECASE)
_GRAPHQL = re.compile(r"/(?:graphql|gql)/?$", re.IGNORECASE)
_LOGIN_OPERATION = re.compile(r"(?:^|&)(?:op|opname|operation|operationname|name)=[^&]{0,40}?(?:log_?in|sign_?in|authenticate)",
                              re.IGNORECASE)
_OTHER_FORM = re.compile(r"(?:^|&)action=(?:lostpassword|retrievepassword|resetpass|rp|register|logout|postpass)\b", re.IGNORECASE)
_ASSET = re.compile(r"\.(?:css|js|mjs|map|json|webmanifest|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|eot|otf|mp[34]|webm|txt|xml)$",
                    re.IGNORECASE)


def login_page(path: str) -> Optional[Tuple[str, bool]]:
    """(name of the login page, whether its path is only used for logins), or None if it is none."""
    path, _, query = path.partition("?")
    m = _LOGIN.search(path)
    if m:
        return None if query and _OTHER_FORM.search(query) else (path.rstrip("/").lower()[-200:], m["api"] is None)
    if query and _GRAPHQL.search(path) and _LOGIN_OPERATION.search(query):
        return path.rstrip("/").lower()[-200:] + "?login", True
    return None


def _is_page(method: str, path: str, status: int) -> bool:
    """Whether this shows that a visitor went on. 204 is what scripts in a page get when they report
    home, and files are loaded by the login page, too."""
    if method in ("HEAD", "OPTIONS") or not (200 <= status < 300 and status != 204 or status == 304):
        return False
    return _ASSET.search(path.partition("?")[0][-20:]) is None


class Guessing(NamedTuple):
    addresses: int              # 0: this is about the address of the last request alone
    severity: Severity
    text: str


class _Answer:
    """One kind of answer of a login page, and how many addresses did what after it."""
    __slots__ = ("status", "size", "seen", "moved", "retried", "came")

    def __init__(self, status: int, size: int):
        self.status, self.size = status, size
        self.seen = self.moved = self.retried = 0
        self.came = 0                   # got it after a different answer to the attempt before

    @property
    def went_on(self) -> bool:
        return self.moved >= _VOTES and self.moved >= 2 * self.retried

    @property
    def ended(self) -> bool:
        """People stop trying once they are in, also where no other page is in this log."""
        return self.came >= _VOTES and self.seen >= 10 and self.retried * 5 <= self.seen


class _Page:
    __slots__ = ("name", "only_login", "answers", "forms", "denied", "tried", "moved", "fresh", "reports", "known", "learned")

    def __init__(self, name: str, only_login: bool):
        self.name, self.only_login = name, only_login
        self.answers: List[_Answer] = []
        self.forms: Deque[int] = deque(maxlen=8)        # sizes of the page that shows the form
        self.denied = self.tried = self.moved = self.fresh = 0      # addresses
        self.learned: Set[_Answer] = set()                          # refusals, by what people did after them
        self.reports = _Reports()
        self.known = float("-inf")      # when the finding for refusals by status covered it

    def answer(self, status: int, size: int) -> _Answer:
        """Sizes differ a little: a token in the page, the name that was typed in, compression."""
        near = [a for a in self.answers if a.status == status and abs(a.size - size) <= max(a.size, size) // 50]
        if near:
            return min(near, key=lambda a: abs(a.size - size))
        if len(self.answers) >= _MAX_ANSWERS:
            least = min(self.answers, key=lambda a: a.seen)
            self.answers.remove(least)
            self.learned.discard(least)
        new = _Answer(status, size)
        self.answers.append(new)
        return new

    def refuses(self, a: _Answer) -> bool:
        if a.status in (400, 401, 403, 422, 429):
            return True
        if a.went_on:
            return False
        if a.status == 200 and a.size >= 500 and any(s * .95 - 50 <= a.size <= s * 1.1 + 400 for s in self.forms):
            return True
        if a not in self.learned and (self._retried(a) or self._gave_up(a)):
            self.learned.add(a)                 # kept, or a flood of single attempts could undo it
        return a in self.learned

    def _retried(self, a: _Answer) -> bool:
        if a.retried < _VOTES or a.retried < 2 * a.moved:
            return False
        others = [b for b in self.answers if b is not a]
        return any(b.went_on for b in others) or a.retried * 2 >= a.seen and any(b.ended for b in others)

    def _gave_up(self, a: _Answer) -> bool:
        """Nobody goes on after it, while most do after a longer answer, which may hold the session."""
        if a.status // 100 != 2 or a.size == 0 or a.seen < 20 or a.moved * 20 > a.seen:
            return False
        return any(b.went_on and b.status // 100 == 2 and b.size > a.size and b.moved * 2 >= b.seen for b in self.answers)

    def accepts(self, a: _Answer) -> bool:
        if a.status >= 400 or self.refuses(a):
            return False
        if self.denied >= _VOTES:               # it does say so when a password is wrong
            return True
        if not (a.went_on or a.ended and a.came == max(b.came for b in self.answers)):
            return False
        return any(b is not a and b.status not in (403, 429) and b.retried >= _VOTES and self.refuses(b) for b in self.answers)


class _Try:
    __slots__ = ("time", "page", "answer", "known", "moved", "back", "bare", "agent")

    def __init__(self, time: float, page: _Page, answer: _Answer, known: bool, bare: bool, agent: int):
        self.time, self.page, self.answer, self.agent = time, page, answer, agent
        self.known = known              # refused, and counted by sentineld.logins
        self.moved = self.back = False  # went on to another page, or was sent back to the login page
        self.bare = bare                # with no other request before or after it

    @property
    def refused(self) -> bool:
        return self.known or self.back and not self.moved or self.page.refuses(self.answer)

    def is_open(self, refused: Set[_Answer]) -> bool:
        """The opposite, where it was worked out before which answers of the page are refusals."""
        return self.answer not in refused and not self.known and (self.moved or not self.back)


class _Reports:
    """Report once, again if it got worse, and again if it is back after a pause."""
    __slots__ = ("severity", "time")

    def __init__(self) -> None:
        self.severity, self.time = Severity.INFO, float("-inf")

    def new(self, severity: Severity, now: float, pause: float) -> bool:
        if abs(now - self.time) <= pause and severity <= self.severity:
            self.time = now
            return False
        self.severity, self.time = severity, now
        return True


class _Client:
    __slots__ = ("tries", "votes", "reports", "known")

    def __init__(self, tries: int):
        self.tries: Deque[_Try] = deque(maxlen=tries)
        self.votes: Set[Tuple[str, int]] = set()
        self.reports = _Reports()
        self.known = float("-inf")

    def votes_first(self, about: str, what: object) -> bool:
        """Each address has one vote, however often it tries."""
        vote = (about, id(what))
        if vote in self.votes or len(self.votes) >= 40:
            return False
        self.votes.add(vote)
        return True


class _Clients:
    """The addresses that tried to log in, the longest unseen first."""

    def __init__(self, most: int, tries: int):
        self._few: "OrderedDict[str, _Client]" = OrderedDict()
        self._many: "OrderedDict[str, _Client]" = OrderedDict()
        self._most, self._tries = max(1, most // 2), tries

    def __len__(self) -> int:
        return len(self._few) + len(self._many)

    def __iter__(self) -> Iterator[_Client]:
        yield from self._few.values()
        yield from self._many.values()

    def items(self) -> Iterator[Tuple[str, _Client]]:
        yield from self._few.items()
        yield from self._many.items()

    def get(self, ip: str) -> Optional[_Client]:
        return self._few.get(ip) or self._many.get(ip)

    def touch(self, ip: str, now: float) -> _Client:
        client = self._few.pop(ip, None) or self._many.pop(ip, None) or _Client(self._tries)
        group = self._many if len(client.tries) >= 2 else self._few
        group[ip] = client
        for group in (self._few, self._many):
            while group:
                oldest = next(iter(group.values()))
                if len(group) <= self._most and (not oldest.tries or abs(now - oldest.tries[-1].time) <= _SLOW):
                    break
                group.popitem(last=False)
        return client


class _Recent:
    """Which addresses asked for anything but a login in the last half hour. Two addresses may
    share a place; then one looks more like an ordinary visitor than it is."""

    def __init__(self) -> None:
        self._marks = bytearray(65_536)

    @staticmethod
    def _step(now: float) -> int:
        return int(now // 600) % 255 + 1

    def add(self, ip: str, now: float) -> None:
        self._marks[hash(ip) & 65_535] = self._step(now)

    def has(self, ip: str, now: float) -> bool:
        mark = self._marks[hash(ip) & 65_535]
        return mark > 0 and (self._step(now) - mark) % 255 <= 3


class _Distinct:
    """About how many different addresses, in fixed memory."""

    def __init__(self) -> None:
        self._marks, self.count = bytearray(16_384), 0

    def add(self, ip: str) -> None:
        place = hash(ip) & 16_383
        if not self._marks[place]:
            self._marks[place] = 1
            self.count += 1

    @property
    def full(self) -> bool:
        return self.count > 12_000


class AnswerWatch:
    """
    Feed it every request. *window* is in seconds; *failures* is how many attempts of one
    address, or how many addresses, are worth a report.
    """

    def __init__(self, window: float = 21_600, failures: int = 20, max_clients: int = 20_000):
        self.window, self.failures = max(1, window), max(5, failures)       # fewer say nothing about a habit
        self._clients = _Clients(max_clients, self.failures)
        self._pages: Dict[str, _Page] = {}
        self._recent = _Recent()
        self._visitors, self._users = _Distinct(), _Distinct()
        self._ordinary = False

    def feed(self, ip: str, now: float, method: str, path: str, status: int, size: int, agent: str = "",
             known: bool = False, reported: Tuple[int, int] = (0, 0)) -> List[Guessing]:
        """*known*: :mod:`~sentineld.logins` counted this as refused. *reported*: what it just reported."""
        login, method = login_page(path), method.upper()
        if login is None or method != "POST":
            self._other(ip, now, method, path, status, size, login)
            return []
        if not (200 <= status < 400 or status in (400, 401, 403, 422, 429)):
            return []
        page = self._page(*login)
        client = self._try(ip, now, page, status, size, agent, known)
        if reported[0]:
            client.known = now
        if reported[1]:
            page.known = now
        return [g for g in (self._one(client, now), self._many(page, now)) if g]

    def late(self) -> List[Tuple[str, str, Guessing]]:
        """(address, login page, finding) for what only shows at the end of a log, when more is known
        about the answers than while the attempts came in. The address is "" for many of them."""
        out = []
        for ip, client in self._clients.items():
            g = self._judged(client)
            if g and g.severity > client.reports.severity:
                out.append((ip, client.tries[-1].page.name, g))
        for page in self._pages.values():
            if page.tried < self.failures or page.reports.severity > Severity.INFO or page.known > float("-inf"):
                continue
            parts: Dict[int, List[int]] = {}        # the attempts of each window's length
            whole = [0, 0]
            for time, failed in self._states(page, float("inf")):
                parts.setdefault(int(time // self.window), [0, 0])[failed] += 1
                whole[failed] += 1
            worst = max(parts.values(), key=lambda c: c[1], default=whole)
            g = self._spread(worst, whole)
            if g:
                out.append(("", page.name, g))
        return out

    # -- collecting -------------------------------------------------------- #

    def _page(self, name: str, only_login: bool) -> _Page:
        page = self._pages.get(name)
        if page is None:
            if len(self._pages) >= _MAX_PAGES:      # invented paths have few visitors
                del self._pages[min(self._pages, key=lambda n: self._pages[n].tried)]
            page = self._pages[name] = _Page(name, only_login)
        return page

    def _try(self, ip: str, now: float, page: _Page, status: int, size: int, agent: str, known: bool) -> _Client:
        client = self._clients.touch(ip, now)
        if client.tries:
            last = client.tries[-1]
            if now < last.time - self.window:       # joined logs: another file, perhaps the same days again
                client.tries.clear()
        answer = page.answer(status, size)
        if client.tries and client.tries[-1].page is page and abs(now - client.tries[-1].time) <= _FOLLOWS:
            last = client.tries[-1]
            if not last.moved:
                last.answer.retried += client.votes_first("retried", last.answer)
            if last.answer is not answer:
                answer.came += client.votes_first("came", answer)
        client.tries.append(_Try(now, page, answer, known, not self._recent.has(ip, now), hash(agent)))
        answer.seen += client.votes_first("seen", answer)
        page.denied += status == 401 and client.votes_first("denied", page)
        if client.votes_first("tried", page):
            page.tried += 1
            page.fresh += 1
        self._users.add(ip)
        self._weigh()
        return client

    def _other(self, ip: str, now: float, method: str, path: str, status: int, size: int, login: Optional[Tuple[str, bool]]) -> None:
        self._recent.add(ip, now)
        client = self._clients.get(ip)
        if client and client.tries:
            client.tries[-1].bare = False
        if login:
            if method == "GET" and status == 200:
                page = self._page(*login)
                if size not in page.forms:
                    page.forms.append(size)
            if client and client.tries and client.tries[-1].answer.status // 100 == 3 and 0 <= now - client.tries[-1].time <= _BACK:
                client.tries[-1].back = True
            return
        if not _is_page(method, path, status):
            return
        if method != "POST":
            self._visitors.add(ip)
            self._weigh()
        if client:
            self._moved(client, now)

    def _moved(self, client: _Client, now: float) -> None:
        """The newest attempt without a page gets this one: many people can share an address."""
        for t in reversed(client.tries):
            if not 0 <= now - t.time <= _FOLLOWS:
                return
            if t.moved:
                continue
            t.moved = True
            if t is client.tries[-1]:
                t.answer.moved += client.votes_first("moved", t.answer)
                t.page.moved += client.votes_first("went on", t.page)
            return

    def _weigh(self) -> None:
        """Whether this log is of a site that people visit, not only of a service for logins."""
        if self._visitors.count >= 10:
            self._ordinary = self._visitors.count >= self._users.count
        if self._visitors.full or self._users.full:
            self._visitors, self._users = _Distinct(), _Distinct()

    # -- judging ----------------------------------------------------------- #

    def _one(self, client: _Client, now: float) -> Optional[Guessing]:
        g = self._judged(client)
        times = [t.time for t in client.tries]
        pause = self.window if max(times) - min(times) <= self.window else _SLOW
        return g if g and client.reports.new(g.severity, now, pause) else None

    def _judged(self, client: _Client) -> Optional[Guessing]:
        tries, n = list(client.tries), self.failures
        if len(tries) < n or abs(tries[-1].time - client.known) <= _SLOW:
            return None
        times = [t.time for t in tries]
        span = max(times) - min(times)
        if span > _SLOW or span <= self.window and all(t.known for t in tries):
            return None
        severity, why = self._verdict(tries, span)
        if severity is None:
            return None
        return Guessing(0, severity, f"{n} logins within {self._within(span)}{', a few at a time' if span > self.window else ''}: {why}")

    def _verdict(self, tries: List[_Try], span: float) -> Tuple[Optional[Severity], str]:
        n, page = len(tries), tries[-1].page
        refused = sum(t.refused for t in tries)
        got_in = sum(not t.refused and (t.moved or t.page.accepts(t.answer)) for t in tries)
        # Over days, a forgetful person fails often as well, but gets in now and then.
        if refused >= (.7 if span <= self.window else .95) * n:
            return Severity.MEDIUM, f"{refused} of the answers look like refusals ({_described(tries)}). This looks like password guessing."
        if got_in > (.1 * n if span <= self.window else 0) or not page.only_login:
            return None, ""
        return self._alone(tries, span, page.moved >= _VOTES and page.moved * 2 >= page.tried)

    def _alone(self, tries: List[_Try], span: float, usual: bool) -> Tuple[Optional[Severity], str]:
        """Judges attempts after which the address did nothing else. *usual*: other visitors go on."""
        n = len(tries)
        bare = self._ordinary and sum(t.bare for t in tries) >= .9 * n
        why = f"it hardly ever opened another page after them ({_described(tries)})"
        if span <= n:                           # one a second, and nobody goes on
            return Severity.MEDIUM, f"{why}, and people are not that fast. This looks like password guessing."
        if usual or bare and sum(t.answer.status // 100 == 3 for t in tries) >= .9 * n:
            why += ", as other visitors do" if usual else ", or anything else"
            if _steady(tries):
                return Severity.LOW, f"{why}. They come as evenly as a monitoring check of yours would, or slow password guessing."
            return Severity.MEDIUM, f"{why}. This looks like password guessing."
        if bare and span <= self.window and len({(t.answer, t.agent) for t in tries}) == 1:
            return Severity.LOW, f"{why}, and all answers are alike. This may be password guessing, or a program that logs in often."
        return None, ""

    def _many(self, page: _Page, now: float) -> Optional[Guessing]:
        # Looks at all addresses, so not on each attempt when there are many.
        if page.tried < self.failures or page.fresh <= len(self._clients) // 40 or abs(now - page.known) <= self.window:
            return None
        page.fresh = 0
        counts = {self.window: [0, 0], max(_SLOW, self.window): [0, 0]}
        for time, failed in self._states(page, now):
            for window, count in counts.items():
                if abs(now - time) <= window:
                    count[failed] += 1
        long = max(_SLOW, self.window)
        g = self._spread(counts[self.window], counts[long] if abs(now - page.known) > _SLOW else [0, 0])
        return g if g and page.reports.new(Severity.MEDIUM, now, self.window if g.addresses == counts[self.window][1] else long) else None

    def _spread(self, recent: List[int], whole: List[int]) -> Optional[Guessing]:
        """Judges how many addresses got in and how many failed, within the window and within two weeks."""
        (got_in, failed), (all_in, all_failed) = recent, whole
        others = all_in + all_failed - got_in - failed
        # As many fail as get in where that is unusual, or nearly all do.
        usual = (all_failed - failed) / others if others >= 50 else 1
        odd = 2 * failed >= got_in and failed * (1 - usual) >= 4 * got_in * usual and usual < 1
        window = self.window
        if failed < self.failures or not (failed >= 4 * got_in or odd):
            if all_failed < 2 * self.failures or all_failed < all_in:
                return None
            window, failed, got_in = max(_SLOW, self.window), all_failed, all_in
        return Guessing(failed, Severity.MEDIUM,
                        f"{failed} addresses within {self._within(window)} got an answer to their login that looks like a refusal, and "
                        f"{got_in} got in. This looks like password guessing spread over many addresses.")

    def _states(self, page: _Page, now: float) -> Iterator[Tuple[float, bool]]:
        """For each address that tried this page last: when, and whether it failed to log in. Those of
        which that cannot be told are left out."""
        refused = {a for a in page.answers if page.refuses(a)}
        accepted = {a for a in page.answers if page.accepts(a)}
        for client in self._clients:
            if client.tries and client.tries[-1].page is page:
                unclear = [t for t in client.tries if t.is_open(refused)]
                if _any_in(unclear, accepted):
                    yield client.tries[-1].time, False
                elif not unclear or self._scripted(client.tries, now):
                    yield client.tries[-1].time, True

    def _scripted(self, tries: Deque[_Try], now: float) -> bool:
        """A browser follows a redirect at once. Not a single other request: this was none."""
        return (self._ordinary and abs(now - tries[-1].time) > _FOLLOWS
                and all(t.bare and t.answer.status // 100 == 3 for t in tries))

    def _within(self, span: float) -> str:
        return f"{self.window / 3600:g} h" if span <= self.window else f"{max(_SLOW, self.window) / _DAY:g} days"


def _any_in(tries: List[_Try], accepted: Set[_Answer]) -> bool:
    return any(t.moved or t.answer in accepted for t in tries)


def _steady(tries: List[_Try]) -> bool:
    gaps = [b.time - a.time for a, b in zip(tries, list(tries)[1:])]
    return mean(gaps) >= 30 and pstdev(gaps) <= max(2, mean(gaps) * .05)


def _described(tries: List[_Try]) -> str:
    counts: Dict[_Answer, int] = {}
    for t in tries:
        counts[t.answer] = counts.get(t.answer, 0) + 1
    most = max(counts, key=lambda a: counts[a])
    return f"mostly status {most.status}" + (f" with about {most.size} bytes" if most.size else "")
