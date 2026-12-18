"""Find records in the flogs, newest first.

Lines are matched as raw bytes and only those shown are parsed. Pages are refreshed every
few seconds, so what a file gave for a query is kept, and the hour being written is only
read from where the last search stopped.
"""

import heapq
import json
import threading
import time
from collections import OrderedDict, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from my_siem.clock import HOUR
from my_siem.flogs.files import FlogFile, list_flogs, read_raw, size_of
from my_siem.flogs.record import Record, timestamp

# Where the timestamp sits in every line: {"timestamp":"2026-11-27T14:04:05.000000Z"
_AT = slice(14, 41)
# Lines kept for refreshes, over every query.
CACHED_LINES = 50_000
PAGE = 100
# A wide search stops here and tells how far it got, rather than time out.
BUDGET = 10.0

type Match = tuple[bytes, int, bytes]  # timestamp, offset in the file, line


@dataclass(frozen=True)
class Query:
    """Records of [since, until) holding at least one fragment of every group."""

    since: float
    until: float
    groups: tuple[tuple[bytes, ...], ...] = ()

    def holds(self, line: bytes) -> bool:
        """Whether `line` has a fragment of every group, whatever its time."""
        return all(any(x in line for x in group) for group in self.groups)


@dataclass
class Found:
    rows: list[tuple[str, Record]] = field(default_factory=list)  # metric, record
    more: bool = False
    # Everything from here on was searched; None when the whole period was.
    reached: int | None = None


@dataclass
class _Cached:
    offset: int = 0
    size: int = -1
    matches: list[Match] = field(default_factory=list)


def _read_matches(
    path: Path, offset: int, query: Query, need: int, low: bytes, high: bytes | None
) -> tuple[int, list[Match]]:
    """Where the file ends, and at least the `need` newest matches from `offset` on."""
    found: list[Match] = []
    for line in read_raw(path, offset):
        at = line[_AT]
        if at >= low and (high is None or at < high) and query.holds(line):
            found.append((at, offset, line))
            if len(found) > 4 * need:
                found = heapq.nlargest(need, found)
        offset += len(line)
    return offset, found


class Searcher:
    """Thread-safe: the frontend answers requests from several threads."""

    def __init__(self, root: Path, clock: Callable[[], float] = time.monotonic) -> None:
        self._root = root
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: OrderedDict[tuple[object, ...], _Cached] = OrderedDict()
        self._cached_lines = 0

    def search(
        self,
        metrics: Iterable[str],
        query: Query,
        skip: int = 0,
        limit: int = PAGE,
        budget: float = BUDGET,
    ) -> Found:
        deadline = self._clock() + budget
        hours: defaultdict[int, list[FlogFile]] = defaultdict(list)
        for metric in metrics:
            for f in list_flogs(self._root, metric, query.since, query.until):
                hours[f.hour].append(f)
        need = skip + limit + 1
        found: list[tuple[Match, str]] = []
        reached = None
        for hour in sorted(hours, reverse=True):
            if self._clock() > deadline:
                reached = hour + HOUR
                break
            matches = [
                (m, f.metric) for f in hours[hour] for m in self._scan(f, query, need)
            ]
            # Hours do not overlap, so each one only adds older records.
            found += sorted(matches, reverse=True)
            if len(found) >= need:
                break
        rows = []
        for (_, _, line), metric in found[skip : skip + limit]:
            try:
                rows.append((metric, json.loads(line)))
            except ValueError:
                continue  # cut short by a crash
        return Found(rows, len(found) >= need, reached)

    def _scan(self, f: FlogFile, query: Query, need: int) -> list[Match]:
        # Bounds only matter, and only tell queries apart, in the hours they cut.
        low = timestamp(query.since).encode() if query.since > f.hour else b""
        high = timestamp(query.until).encode() if query.until < f.hour + HOUR else None
        key = (f.path, query.groups, need, low, high)
        with self._lock:
            entry = self._cache.pop(key, None) or _Cached()
            self._cached_lines -= len(entry.matches)
        size = size_of(f.path)
        if f.compressed and entry.size != size:
            entry = _Cached()  # never read, or late records were added
        if entry.size != size:
            offset, new = _read_matches(f.path, entry.offset, query, need, low, high)
            entry = _Cached(offset, size, heapq.nlargest(need, entry.matches + new))
        with self._lock:
            if key not in self._cache:
                self._cache[key] = entry
                self._cached_lines += len(entry.matches)
            while self._cached_lines > CACHED_LINES or len(self._cache) > CACHED_LINES:
                _, old = self._cache.popitem(last=False)
                self._cached_lines -= len(old.matches)
        return entry.matches
