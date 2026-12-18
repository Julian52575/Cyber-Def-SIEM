"""Flog files: one folder per metric and Paris day, one file per Paris hour.

    flogs/ssh/2026-11-27/ssh.2026-11-27T15+0100.flog.jsonl[.gz]

A record goes to the file of the hour it happened in, so reading files newest first
gives records newest first, whenever they were written.
"""

import gzip
import logging
import os
import re
import shutil
from collections import defaultdict
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from my_siem.clock import HOUR, hour_start, local
from my_siem.flogs.record import Record, at_of, dumps

logger = logging.getLogger(__name__)

MB = 1024 * 1024
# With the UTC offset: when DST ends, 02:00 comes twice, as +0200 then +0100.
_STAMP = "%Y-%m-%dT%H%z"
_NAME = re.compile(r"\.(\d{4}-\d\d-\d\dT\d\d[+-]\d{4})\.flog\.jsonl(\.gz)?$")
# Entries of an hour may be read a little after it ended.
SETTLE = 300
# Closed hours written by a catch-up are compressed as it goes, not all at its end.
MAX_PLAIN = 64 * MB


@dataclass(frozen=True)
class FlogFile:
    metric: str
    path: Path
    hour: int

    @property
    def compressed(self) -> bool:
        return self.path.suffix == ".gz"


def flog_path(root: Path, metric: str, hour: int) -> Path:
    t = local(hour)
    name = f"{metric}.{t.strftime(_STAMP)}.flog.jsonl"
    return root / metric / t.strftime("%Y-%m-%d") / name


def list_flogs(
    root: Path, metric: str, since: float = 0, until: float = float("inf")
) -> list[FlogFile]:
    """The metric's files that can hold records of [since, until), oldest first."""
    first = local(since).strftime("%Y-%m-%d") if since > 0 else ""
    found: dict[int, FlogFile] = {}
    with suppress(FileNotFoundError):
        days = [d for d in (root / metric).iterdir() if d.name >= first]
        for day in days:
            for p in _entries(day):
                m = _NAME.search(p.name)
                if m is None:
                    continue
                hour = int(datetime.strptime(m[1], _STAMP).timestamp())
                # A crash while compressing leaves both: the plain file is complete.
                if hour + HOUR <= since or hour >= until or (m[2] and hour in found):
                    continue
                found[hour] = FlogFile(metric, p, hour)
    return [found[h] for h in sorted(found)]


def _entries(folder: Path) -> list[Path]:
    """Plain files before compressed ones."""
    try:
        return sorted(folder.iterdir(), key=lambda p: p.suffix == ".gz")
    except (FileNotFoundError, NotADirectoryError):
        return []


def size_of(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def metric_bytes(root: Path, metric: str) -> int:
    return sum(size_of(f.path) for f in list_flogs(root, metric))


def read_raw(path: Path, offset: int = 0) -> Iterator[bytes]:
    """Complete lines from `offset`. A damaged compressed file yields what is readable."""
    try:
        with gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb") as f:
            f.seek(offset)
            for line in f:
                if not line.endswith(b"\n"):
                    return  # still being written
                yield line
    except (EOFError, OSError) as e:
        if not isinstance(e, FileNotFoundError):
            logger.warning("cannot read %s: %s", path, e)


class FlogStore:
    """The only writer of the flogs. Not thread-safe: the backend's main loop owns it."""

    def __init__(
        self, root: Path, max_bytes: int, keep_bytes: int, gid: int | None = None
    ) -> None:
        self.root = root
        self.max_bytes = max_bytes
        self.keep_bytes = keep_bytes
        self._gid = gid
        self.bytes: defaultdict[str, int] = defaultdict(int)
        self._closed_plain: dict[Path, int] = {}
        self.folder(root)

    def folder(self, path: Path) -> None:
        for p in [*reversed(path.parents), path]:
            if p == self.root or self.root in p.parents:
                if not p.is_dir():
                    p.mkdir(parents=True)
                # The my_siem group must enter the folder to read the flogs.
                # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
                os.chmod(p, 0o750)
                if self._gid is not None:
                    os.chown(p, -1, self._gid)

    def _own(self, fd: int) -> None:
        os.fchmod(fd, 0o640)
        if self._gid is not None:
            os.fchown(fd, -1, self._gid)

    def write(self, metric: str, records: list[Record], now: float) -> None:
        """Append `records`, taking out of the list those that reached the disk.

        On OSError (disk full...) the rest stays in the list, to be tried again.
        """
        hours: defaultdict[int, list[Record]] = defaultdict(list)
        for r in records:
            hours[hour_start(at_of(r))].append(r)
        for hour in sorted(hours):
            data = "".join(dumps(r) + "\n" for r in hours[hour]).encode()
            path = flog_path(self.root, metric, hour)
            if not path.parent.is_dir():
                self.folder(path.parent)
            gz = path.with_name(path.name + ".gz")
            if gz.exists() and not path.exists():
                self.bytes[metric] += self._add_member(gz, data)
            else:
                self.bytes[metric] += self._append(path, data)
                if hour < hour_start(now):
                    self._closed_plain[path] = size_of(path)
            done = {id(r) for r in hours[hour]}
            records[:] = [r for r in records if id(r) not in done]
        if sum(self._closed_plain.values()) > MAX_PLAIN:
            self.compress_closed()

    def _append(self, path: Path, data: bytes) -> int:
        fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o640)
        with os.fdopen(fd, "rb+", buffering=0) as f:
            self._own(fd)
            size = f.seek(0, os.SEEK_END)
            if size:
                f.seek(size - 1)
                if f.read(1) != b"\n":
                    data = b"\n" + data  # a crash cut the last record short
            try:
                view = memoryview(data)
                while view:
                    view = view[f.write(view) :]
            except OSError:
                f.truncate(size)
                raise
        return len(data)

    def _add_member(self, gz: Path, data: bytes) -> int:
        """Rewritten aside then renamed: a crash must not leave a truncated member."""
        member = gzip.compress(data, mtime=0)
        tmp = gz.with_name(gz.name + ".tmp")
        with tmp.open("wb") as dst:
            self._own(dst.fileno())
            with gz.open("rb") as src:
                shutil.copyfileobj(src, dst)
            dst.write(member)
        os.replace(tmp, gz)
        return len(member)

    def _compress(self, path: Path) -> None:
        gz = path.with_name(path.name + ".gz")
        tmp = gz.with_name(gz.name + ".tmp")
        with path.open("rb") as src, tmp.open("wb") as raw:
            self._own(raw.fileno())
            with gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=6, mtime=0) as dst:
                shutil.copyfileobj(src, dst, MB)
        os.replace(tmp, gz)
        path.unlink()

    def compress_closed(self) -> None:
        for path in self._closed_plain:
            if path.exists():
                self._compress(path)
        self._closed_plain.clear()

    def sweep(self, metrics: list[str], now: float) -> None:
        """Compress the hours that ended, then free space."""
        self._closed_plain.clear()
        for metric in metrics:
            for f in list_flogs(self.root, metric):
                if not f.compressed and f.hour + HOUR + SETTLE <= now:
                    self._compress(f.path)
            self.trim(metric, now)

    def trim(self, metric: str, now: float) -> None:
        """Past `max_bytes`, delete the oldest files until `keep_bytes` are left.

        Never for their age, and never the file being written.
        """
        files = [(f, size_of(f.path)) for f in list_flogs(self.root, metric)]
        total = sum(size for _, size in files)
        if total > self.max_bytes:
            for f, size in files:
                if total <= self.keep_bytes or f.hour >= hour_start(now):
                    break
                f.path.unlink(missing_ok=True)
                total -= size
                with suppress(OSError):  # not empty yet
                    f.path.parent.rmdir()
        self.bytes[metric] = total
