"""What the backend keeps between runs, and tells the frontend."""

import json
import logging
import os
from pathlib import Path
from typing import Any

from my_siem.active import Sessions
from my_siem.flogs.record import Record
from my_siem.flogs.rollup import Rollup
from my_siem.metrics import METRICS

logger = logging.getLogger(__name__)

FORMAT = 1
# Entries listed per metric, newest first: a flood must not grow the file forever.
MAX_LISTED = 2000


def write_json(path: Path, data: dict[str, Any], gid: int | None) -> None:
    """Written aside then renamed: readers, and a crash, see the old file or the new one."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        os.fchmod(fd, 0o640)
        if gid is not None:
            os.fchown(fd, -1, gid)
        json.dump(data, out, separators=(",", ":"))
    os.replace(tmp, path)


class State:
    """Counts and reading positions, saved together: after a crash both go back to the
    same point, so a line read again is counted once."""

    def __init__(self) -> None:
        self.saved_at = 0.0
        self.sources: dict[str, dict[str, Any]] = {}
        self.migration: dict[str, Any] = {}
        self.counts = {metric: Rollup() for metric in METRICS}
        # None: never followed, to be found in the flogs.
        self.sessions: Sessions | None = None

    @classmethod
    def load(cls, path: Path) -> "State":
        """Raises ValueError on a file that makes no sense."""
        state = cls()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return state
        if not isinstance(data, dict) or data.get("format") != FORMAT:
            raise ValueError(f"{path}: not a state of format {FORMAT}")
        state.saved_at = data["saved_at"]
        state.sources = data["sources"]
        state.migration = data["migration"]
        if "sessions" in data:
            state.sessions = Sessions(data["sessions"])
        for metric, counts in data["counts"].items():
            if metric in state.counts:
                state.counts[metric] = Rollup.from_json(counts)
        return state

    def save(self, path: Path, now: float, gid: int | None) -> None:
        data = {
            "format": FORMAT,
            "saved_at": now,
            "sources": self.sources,
            "migration": self.migration,
            "counts": {m: r.to_json(now) for m, r in self.counts.items()},
            **(
                {"sessions": self.sessions.to_json()}
                if self.sessions is not None
                else {}
            ),
        }
        write_json(path, data, gid)
        self.saved_at = now


class ActiveFile:
    """Its modification time says when the list was made, so that a list that did not
    change costs no write."""

    def __init__(self, path: Path, gid: int | None) -> None:
        self._path = path
        self._gid = gid
        self._written: dict[str, Any] | None = None

    def write(self, lists: dict[str, list[Record]], now: float) -> None:
        data = {
            metric: {
                "total": len(records),
                "entries": sorted(
                    records, key=lambda r: str(r["timestamp"]), reverse=True
                )[:MAX_LISTED],
            }
            for metric, records in lists.items()
        }
        try:
            if data != self._written:
                write_json(self._path, data, self._gid)
                self._written = data
            os.utime(self._path, (now, now))
        except OSError as e:
            self._written = None
            logger.warning("cannot save %s: %s", self._path, e)
