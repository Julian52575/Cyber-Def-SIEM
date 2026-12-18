"""Syslog lines, as rsyslog writes them to auth.log and kern.log."""

import re
from datetime import datetime
from typing import NamedTuple


class Message(NamedTuple):
    at: float
    tag: str  # the program
    pid: int | None
    text: str


# rsyslog's default since Debian 12 / Ubuntu 23.10, with the offset: unambiguous.
_ISO = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})"
# The traditional one: no year, no zone; the host's local time.
_BSD = r"[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}"
# Anchored: a program name quoted inside a message must not pass for the sender.
_LINE = re.compile(
    rf"^(?:(?P<iso>{_ISO})|(?P<bsd>{_BSD})) \S+ "
    r"(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: ?(?P<text>.*)$"
)


def parse_bsd_time(stamp: str, now: float) -> float:
    year = datetime.fromtimestamp(now).year
    try:
        at = _bsd(year, stamp)
    except ValueError:  # 29 February, read the year after
        return _bsd(year - 1, stamp)
    # A December line read in January is from last year.
    return _bsd(year - 1, stamp) if at > now + 86400 else at


def _bsd(year: int, stamp: str) -> float:
    return datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S").timestamp()


def parse_line(line: str, now: float) -> Message | None:
    m = _LINE.match(line.rstrip("\r\n"))
    if m is None:
        return None
    try:
        if m["iso"]:
            at = datetime.fromisoformat(m["iso"]).timestamp()
        else:
            at = parse_bsd_time(m["bsd"], now)
    except ValueError:
        return None
    return Message(at, m["tag"], int(m["pid"]) if m["pid"] else None, m["text"])
