"""What the backend keeps between runs, and tells the frontend."""

import json
import os
from pathlib import Path
from typing import Any

from my_siem.flogs.rollup import Rollup
from my_siem.metrics import METRICS

FORMAT = 1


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
        }
        write_json(path, data, gid)
        self.saved_at = now
