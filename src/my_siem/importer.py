"""Read the system logs again over a period, and add the entries the flogs do not have.

The siem already catches up on its own. This is for what it cannot know of: rotated copies
put back in place, flogs deleted to free space, alerts that a new setting would have raised.
It runs a batch at a time in the backend's loop, so live entries keep being recorded.
"""

import json
import logging
import re
import time
import zlib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from my_siem.clock import HOUR, add_days, day_start, hour_start
from my_siem.config import Config, Layout
from my_siem.detect import Detector
from my_siem.entry import Entry
from my_siem.flogs.files import FlogStore, list_flogs, read_raw
from my_siem.flogs.migrate import content
from my_siem.flogs.record import (
    ALERT,
    CLIENT_IP,
    MIGRATED,
    POSITION,
    USER,
    Record,
    at_of,
    dumps,
)
from my_siem.flogs.rollup import Rollup
from my_siem.flogs.window import TIERS, Window
from my_siem.metrics import METRICS
from my_siem.parsers import Parsers
from my_siem.sources.source import Source
from my_siem.state import write_json

logger = logging.getLogger(__name__)

SOURCES = ("auth_log", "access_log", "audit_log", "kern_log")
UNITS = ("hour", "day")
ACTIVE = frozenset({"waiting", "estimating", "importing"})
# How far from a migrated alert the same one may be: it was raised from another source.
NEAR = 60.0
REPORT_EVERY = 1.0
HOURS_KEPT = 8

_ID = re.compile(r"^[0-9a-f]{16}$")
_POSITION = re.compile(rb'"siem\.source\.position":"([^"]+)"')
_EVENT = re.compile(rb'"event_name":"([^"]+)"')


class ImportRefused(ValueError):
    pass


def check_request(data: dict[str, Any]) -> dict[str, Any]:
    """What an estimate asks for, checked on both sides of the pipe."""
    sources, unit, count = data.get("sources"), data.get("unit"), data.get("count")
    if (
        not isinstance(sources, list)
        or not sources
        or not all(isinstance(s, str) and s in SOURCES for s in sources)
    ):
        raise ImportRefused("Pick at least one log to import.")
    if unit not in UNITS or type(count) is not int:
        raise ImportRefused("Enter a whole number of hours or days.")
    try:
        Window(unit, count)
    except ValueError as e:
        raise ImportRefused(f"{str(e).capitalize()}.") from e
    return {
        "sources": [s for s in SOURCES if s in sources],
        "unit": unit,
        "count": count,
    }


class _Hour:
    """What the flogs already hold of one metric and hour."""

    def __init__(self) -> None:
        self.positions: set[tuple[str, str]] = set()
        # Entries read from files that are gone, or under another form: by what they say.
        self.contents: Counter[tuple[Any, ...]] = Counter()
        self.alerts: defaultdict[tuple[str, str], list[float]] = defaultdict(list)

    def add(self, line: bytes, files: AbstractSet[str]) -> None:
        """Take a line of a flog; `files` are the generations being read again."""
        name, position = _EVENT.search(line), _POSITION.search(line)
        if name is None:
            return
        where = position[1].decode() if position else ""
        self.positions.add((name[1].decode(), where))
        alert = name[1].startswith(ALERT.encode())
        read_again = where.rpartition(":")[0] in files
        if read_again and not alert:
            return
        r = json.loads(line)
        a = r["attributes"]
        if alert and (a.get(MIGRATED) or "siem.alert.window" in a):
            self.alerts[_who(r)].append(at_of(r))
        elif not read_again:
            self.contents[content(r) if a.get(MIGRATED) else _exact(r)] += 1


def _exact(r: Record) -> tuple[Any, ...]:
    return (r["event_name"], r["timestamp"], r["body"])


def _who(r: Record) -> tuple[str, str]:
    a = r["attributes"]
    return r["event_name"], a.get(CLIENT_IP) or a.get(USER) or ""


class _Known:
    def __init__(self, root: Path, files: AbstractSet[str]) -> None:
        """`files` are the generations being read: their entries match by position."""
        self._root = root
        self._files = files
        self._hours: dict[tuple[str, int], _Hour] = {}

    def _hour(self, metric: str, hour: int) -> _Hour:
        key = (metric, hour)
        found = self._hours.get(key)
        if found is None:
            if len(self._hours) >= HOURS_KEPT:
                del self._hours[next(iter(self._hours))]
            found = self._hours[key] = self._load(metric, hour)
        return found

    def _load(self, metric: str, hour: int) -> _Hour:
        h = _Hour()
        for f in list_flogs(self._root, metric, hour, hour + HOUR):
            for line in read_raw(f.path):
                h.add(line, self._files)
        return h

    def has(self, metric: str, r: Record) -> bool:
        at = at_of(r)
        hour = self._hour(metric, hour_start(at))
        if (r["event_name"], r["attributes"][POSITION]) in hour.positions:
            return True
        alert = r["event_name"].startswith(ALERT)
        for key in (_exact(r), None if alert else content(r)):
            if key is not None and hour.contents[key] > 0:
                hour.contents[key] -= 1  # identical lines stay as many as they were
                return True
        return alert and self._raised(metric, r, at)

    def _raised(self, metric: str, r: Record, at: float) -> bool:
        """A count that starts at another entry raises the same alert a little apart."""
        rate = r["attributes"].get("siem.alert.window")
        window = rate or NEAR
        for start in {hour_start(at - window), hour_start(at), hour_start(at + window)}:
            times = self._hour(metric, start).alerts.get(_who(r), [])
            near = [t for t in times if abs(t - at) <= window]
            if near:
                if rate is None:
                    times.remove(min(near, key=lambda t: abs(t - at)))
                return True
        return False


class _Sizes:
    """What the new entries of each metric would weigh once compressed."""

    def __init__(self) -> None:
        self._packed = {m: zlib.compressobj() for m in METRICS}
        self._bytes = dict.fromkeys(METRICS, 0)

    def add(self, metric: str, line: bytes) -> None:
        self._bytes[metric] += len(self._packed[metric].compress(line))

    def grown(self) -> dict[str, int]:
        """By metric, only those that have new entries. Ends the count."""
        for m, z in self._packed.items():
            self._bytes[m] += len(z.flush())
        return {m: n for m, n in self._bytes.items() if n > 8}  # an empty zlib stream


@dataclass
class _Run:
    """One estimate or import, over all of its sources."""

    job: dict[str, Any]
    parsers: Parsers
    detector: Detector
    sizes: _Sizes = field(default_factory=_Sizes)
    # The (metric, day) to count again.
    touched: set[tuple[str, int]] = field(default_factory=set)


class Importer:
    def __init__(
        self,
        layout: Layout,
        config: Config,
        feeds: dict[str, tuple[Source, str]],
        store: FlogStore,
        find_login: Callable[[int, str, float], Record | None],
        keep: Callable[[Entry], None],
        counts: dict[str, Rollup],
        clock: Callable[[], float],
        gid: int | None,
    ) -> None:
        """`feeds` are the followed sources, with the name to show for each."""
        self._layout = layout
        self._config = config
        self._feeds = feeds
        self._store = store
        self._find_login = find_login
        self._keep = keep
        self._counts = counts
        self._clock = clock
        self._gid = gid
        self._run: Iterator[None] | None = None
        self._report_at = 0.0
        self.job = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            job = json.loads(self._layout.imports.read_text("utf-8"))
            if not isinstance(job, dict) or "state" not in job:
                return {}
        except (OSError, ValueError):
            return {}
        if job["state"] in ACTIVE:
            job |= {"state": "failed", "error": "The siem stopped meanwhile."}
            self.job = job
            self._report()
        return job

    def ask(self, data: dict[str, Any]) -> None:
        """A request of the frontend, which is not trusted."""
        try:
            if self._run is not None:
                raise ImportRefused("another one is running")
            new = data.get("id")
            if not isinstance(new, str) or not _ID.match(new):
                raise ImportRefused("no id")
            now = self._clock()
            if data.get("action") == "estimate":
                request = check_request(data)
                window = Window(request["unit"], request["count"])
                job = {**request, "since": window.since(now), "until": now}
            elif data.get("action") == "import":
                old = self.job
                if old.get("state") != "estimated" or old["id"] != data.get("estimate"):
                    raise ImportRefused("it was not estimated")
                keys = ("sources", "unit", "count", "since", "until")
                job = {k: old[k] for k in keys}
            else:
                raise ImportRefused("unknown action")
        except ImportRefused as e:
            logger.warning("refused to import logs: %s", e)
            return
        write = data["action"] == "import"
        self.job = {
            **job,
            "id": new,
            "write": write,
            "state": "waiting",
            "started_at": now,
            "reports": [],
            "warnings": [],
        }
        logger.info(
            "%s %s over the last %d %s(s)",
            "importing" if write else "estimating an import of",
            ", ".join(job["sources"]),
            job["count"],
            job["unit"],
        )
        self._run = self._all(self.job)
        self._report()

    def step(self) -> bool:
        """Read one batch; whether there is more. Call once everything kept is written."""
        if self._run is None:
            return False
        try:
            next(self._run)
        except StopIteration:
            self._run = None
            self._report()
            return False
        except Exception as e:
            # Whatever a log holds, the import must not take the backend down with it.
            logger.exception("the import failed")
            self._run = None
            self.job |= {"state": "failed", "error": str(e)}
            self._report()
            return False
        if time.monotonic() >= self._report_at:
            self._report()
        return True

    def _report(self) -> None:
        self._report_at = time.monotonic() + REPORT_EVERY
        try:
            write_json(self._layout.imports, self.job, self._gid)
        except OSError as e:
            logger.warning("cannot save %s: %s", self._layout.imports, e)

    def _all(self, job: dict[str, Any]) -> Iterator[None]:
        write, wanted = job["write"], job["sources"]
        job["state"] = "importing" if write else "estimating"
        parsers = Parsers(self._config, self._clock, self._find_login)
        run = _Run(job, parsers, Detector(self._config))
        for name in SOURCES:
            # auth.log says which commands of audit.log went through sudo.
            context = name == "auth_log" and "audit_log" in wanted
            if name in wanted or context:
                yield from self._read(run, name)
        if write:
            yield  # the last batch is on disk from here
            self._store.compress_closed()
            for metric, day in sorted(run.touched):
                yield from self._recount(metric, day)
        grown = run.sizes.grown()
        job["packed"] = sum(grown.values())
        job["warnings"] = [] if write else self._too_big(grown)
        job["state"] = "done" if write else "estimated"
        job["ended_at"] = self._clock()
        if write:
            new = sum(r["new"] for r in job["reports"])
            logger.info("import done: %d new entries", new)

    def _read(self, run: _Run, name: str) -> Iterator[None]:
        """Read one source; its entries only count when it was asked for."""
        job, parsers = run.job, run.parsers
        wanted = name in job["sources"]
        source, shown = self._feeds[name]
        report: dict[str, Any] = {
            "source": name,
            "path": shown,
            "read": 0,
            "new": 0,
            "bytes": 0,
        }
        if wanted:
            job["reports"].append(report)
        try:
            history = source.history(job["since"], job["until"])
            known = _Known(self._layout.flogs, history.generations)
            for lines in history.batches():
                entries = [x for line in lines for x in parsers.of[name](line)]
                if name == "audit_log":
                    entries += parsers.audit.flush(force=not lines)
                if wanted:
                    for position, entry in entries:
                        self._take(run, report, known, position, entry)
                yield
            if job["write"] and wanted:
                history.done()
        except OSError as e:
            report["error"] = str(e)

    def _take(
        self,
        run: _Run,
        report: dict[str, Any],
        known: _Known,
        position: str,
        entry: Entry,
    ) -> None:
        """Count an entry and the alerts it raises, and keep those that are new."""
        for metric, r in (entry, *run.detector.feed(entry.record)):
            if not run.job["since"] <= at_of(r) <= run.job["until"]:
                continue
            report["read"] += 1
            r["attributes"][POSITION] = position
            if known.has(metric, r):
                continue
            report["new"] += 1
            line = dumps(r).encode() + b"\n"
            report["bytes"] += len(line)
            run.sizes.add(metric, line)
            if run.job["write"]:
                self._keep(Entry(metric, r))
                run.touched.add((metric, day_start(at_of(r))))

    def _too_big(self, grown: dict[str, int]) -> list[str]:
        return [
            f"{METRICS[m].title} would pass its maximum size: its oldest flogs, imported "
            "ones included, would be deleted."
            for m, size in grown.items()
            if self._store.bytes[m] + size > self._store.max_bytes
        ]

    def _recount(self, metric: str, day: int) -> Iterator[None]:
        """Count a day again from its flogs, rather than add to it: the counts outlive
        the flogs deleted to free space, which may just have been imported again."""
        counts: defaultdict[tuple[str, int], Counter[str]] = defaultdict(Counter)
        recent = TIERS["hour"].oldest(self._clock())
        files = list_flogs(self._layout.flogs, metric, day, add_days(day, 1))
        for i, f in enumerate(files):
            if i:
                yield
            for line in read_raw(f.path):
                self._count(counts, line, day, f.hour >= recent)
        self._counts[metric].at_least(counts, self._clock())

    @staticmethod
    def _count(
        counts: defaultdict[tuple[str, int], Counter[str]],
        line: bytes,
        day: int,
        recent: bool,
    ) -> None:
        name = _EVENT.search(line)
        if name is None:
            return
        key = name[1].decode()
        keys = [key, "alerts"] if key.startswith(ALERT) else [key]
        counts["day", day].update(keys)
        if recent:
            at = datetime.fromisoformat(json.loads(line)["timestamp"]).timestamp()
            for tier in ("hour", "minute"):
                counts[tier, TIERS[tier].start(at)].update(keys)
