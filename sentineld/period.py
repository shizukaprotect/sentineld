"""
The part of a log to look at.

    sentineld logs access.log --since 24h
    sentineld logs access.log --since 2026-12-01 --until 2026-12-03

A time is an age (``90m``, ``24h``, ``7d``, ``2w``, counted back from now), a date, a date with a
time, or a time copied from a log. With an offset such as ``+03:00`` or ``Z`` it is exact.
Without one it is read as the log writes its times, so that what you see in the log is what you
type. Both ends belong to the period, and ``--until`` with a date includes that whole day.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from .log_formats import parse_time

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86_400, "w": 604_800}
_LOCAL = re.compile(r"(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d)(:\d\d)?)?", re.ASCII)


def read_when(text: str, end: bool = False, now: Optional[datetime] = None) -> datetime:
    """The time that *text* stands for, without a zone if it names none. *end*: a date means the end of
    that day, and a minute or second is meant up to its end. Raises :class:`ValueError`."""
    text = text.strip()
    age = re.fullmatch(r"(\d{1,6})([smhdw])", text, re.ASCII)
    try:
        if age:
            return (now or datetime.now(timezone.utc)) - timedelta(seconds=int(age[1]) * _UNITS[age[2]])
        local = _LOCAL.fullmatch(text)
        if local:
            day, minute, second = local.groups()
            length = timedelta(seconds=1) if second else timedelta(minutes=1) if minute else timedelta(days=1)
            start = datetime.fromisoformat(f"{day}T{minute or '00:00'}{second or ':00'}")
            return start + length - timedelta(microseconds=1) if end else start
    except (ValueError, OverflowError):
        raise ValueError(f"there is no such time as {text!r}") from None
    exact = parse_time(re.sub(r"([T ]\d\d:\d\d)(?=[Zz+-])", r"\1:00", text)) if re.search(r"\D", text) else None
    if exact is None:
        raise ValueError(f"cannot read the time {text!r}; write for example 24h, 7d, 2026-12-01, "
                         "2026-12-01T14:30 or 2026-12-01T14:30+03:00")
    return exact + timedelta(seconds=1, microseconds=-1) if end and not exact.microsecond else exact


class Period:
    """Whether a time lies between two others; either may be missing."""

    def __init__(self, since: Optional[datetime] = None, until: Optional[datetime] = None):
        self.since, self.until = since, until
        if since and until and (since.tzinfo is None) == (until.tzinfo is None) and since > until:
            raise ValueError("the period ends before it starts")
        self.outside = 0        # requests that were left out
        self.untimed = 0        # of these, the ones that have no time

    def has(self, time: Optional[datetime]) -> bool:
        inside = time is not None and self._holds(time)
        self.outside += not inside
        self.untimed += time is None
        return inside

    def _holds(self, time: datetime) -> bool:
        # A bound without a zone is compared with the time as it is written in the log.
        plain = time.replace(tzinfo=None)
        return not (self.since and (time if self.since.tzinfo else plain) < self.since
                    or self.until and (time if self.until.tzinfo else plain) > self.until)
