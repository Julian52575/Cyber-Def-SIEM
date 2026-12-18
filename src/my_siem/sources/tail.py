"""Follow a system log file, its rotated copies included, without losing or repeating a line.

A file is known by its generation, a hash of its first line, which survives renaming and
compression. A position is a generation and an offset in its uncompressed content: it names
one line for good, so a restart resumes exactly where the last run stopped.
"""

import gzip
import hashlib
import os
import re
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO, Any, NamedTuple

from my_siem.sources.source import History, Source

# A renamed file may still be written to until its program reopens its log.
DRAIN = 60.0
# How long a vanished or cut file may wait for its rotated copy to show up.
GRACE = 10.0
# A last file missing at startup is only suspicious if it was followed recently: after
# longer, rotation may simply have deleted it.
RECENT = 86400.0
_FIRST_LINE = 4096
BATCH = 2000
# logrotate's default (auth.log.1, auth.log.2.gz), then its dateext (auth.log-20261218).
_ROTATED = re.compile(r"^(?:\.(\d{1,4})|[.-](\d{8,10}))(?:\.gz)?$")


class Line(NamedTuple):
    text: str
    position: str


def rotated(path: Path) -> list[Path]:
    """`path`'s rotated copies, oldest first."""
    found = []
    try:
        for p in path.parent.iterdir():
            if p.name.startswith(path.name) and p != path:
                m = _ROTATED.match(p.name[len(path.name) :])
                if m is not None:
                    age = -int(m[1]) if m[1] else int(m[2])
                    found.append((bool(m[1]), age, p.suffix == ".gz", p))
    except OSError:
        return []
    return [p for *_, p in sorted(found)]


def _open(path: Path) -> IO[bytes]:
    return gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")  # type: ignore[return-value]


def _generation(f: IO[bytes]) -> str | None:
    """Reads from the start of `f`; None until its first line is complete."""
    first = f.readline(_FIRST_LINE)
    if not first.endswith(b"\n") and len(first) < _FIRST_LINE:
        return None
    return hashlib.sha256(first).hexdigest()[:16]


def generation(path: Path) -> str | None:
    try:
        with _open(path) as f:
            return _generation(f)
    except (OSError, EOFError):
        return None


class _Reader:
    def __init__(self, f: IO[bytes], gen: str, offset: int, rotated: bool) -> None:
        self.gen = gen
        self.offset = offset
        self.inode = os.fstat(f.fileno()).st_ino
        self._f = f
        self._rotated = rotated
        f.seek(offset)

    def read(self, limit: int) -> list[Line]:
        lines: list[Line] = []
        while len(lines) < limit:
            try:
                raw = self._f.readline()
            except EOFError:
                break  # being compressed, or damaged
            if not raw:
                break
            # A copy is complete, even when its last line has no end.
            if not raw.endswith(b"\n") and not self._rotated:
                self._f.seek(self.offset)
                break
            position = f"{self.gen}:{self.offset}"
            lines.append(Line(raw.decode("utf-8", "replace"), position))
            self.offset += len(raw)
        return lines

    def close(self) -> None:
        self._f.close()


class LogFile(Source):
    """One system log file to follow."""

    def __init__(
        self,
        path: Path,
        saved: dict[str, Any] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """`saved` is what `state()` returned at the end of the last run."""
        saved = saved or {}
        self.path = path
        self.error: str | None = None
        # Entries up to here are already known: set when a tampered file is read again.
        self.skip_until: float | None = None
        self.last_at: float | None = saved.get("last_at")
        self._clock = clock
        self._offsets: dict[str, int] = dict(saved.get("offsets", {}))
        self._active: str | None = saved.get("active")
        self._current: _Reader | None = None
        self._drained: _Reader | None = None
        self._drain_until = 0.0
        self._suspect_since: float | None = None
        self._gone = False  # an alert was raised, the file is not back yet
        self._tampered: str | None = None
        copies = [(p, generation(p)) for p in rotated(path)]
        self._backlog = [gen for _, gen in copies if gen is not None]
        self._check_restart(saved.get("at", 0.0))
        known = {*self._backlog, self._active, generation(path)}
        self._offsets = {g: o for g, o in self._offsets.items() if g in known}

    def _check_restart(self, stopped_at: float) -> None:
        """Was the file erased or cut while the siem was stopped?"""
        if self._active is None or self._active in self._backlog:
            return
        if generation(self.path) == self._active:
            if self.path.stat().st_size < self._offsets.get(self._active, 0):
                self._tamper("shrank while the siem was stopped")
        elif self._clock() - stopped_at < RECENT:
            self._tamper("was erased while the siem was stopped")

    @property
    def first_run(self) -> bool:
        return self._active is None

    def state(self) -> dict[str, Any]:
        return {
            "offsets": self._offsets,
            "active": self._active,
            "last_at": self.last_at,
            "at": self._clock(),
        }

    def read(self, limit: int) -> list[Line]:
        """The next lines, oldest first; fewer than `limit` once caught up."""
        lines: list[Line] = []
        while len(lines) < limit:
            reader = self._drained or self._next_copy() or self._open_current()
            if reader is None:
                break
            got = reader.read(limit - len(lines))
            self._offsets[reader.gen] = reader.offset
            lines += got
            if got:
                continue
            if reader is not self._drained:
                break
            if self._clock() < self._drain_until:
                # Nothing more for now: go on with the file that replaced it.
                current = self._open_current()
                if current is not None:
                    lines += current.read(limit - len(lines))
                    self._offsets[current.gen] = current.offset
                break
            reader.close()
            self._drained = None
        return lines

    def _next_copy(self) -> _Reader | None:
        while self._backlog:
            gen = self._backlog.pop(0)
            # By generation: the copies may be renamed again while the first are read.
            path = self._copy_of(gen)
            if path is None:
                continue
            try:
                self._drained = _Reader(
                    _open(path), gen, self._offsets.get(gen, 0), rotated=True
                )
            except (OSError, EOFError) as e:
                self.error = str(e)
                continue
            self._drain_until = 0.0
            return self._drained
        return None

    def _copy_of(self, gen: str) -> Path | None:
        return next((p for p in rotated(self.path) if generation(p) == gen), None)

    def _open_current(self) -> _Reader | None:
        if self._current is None and self._suspect_since is None:
            try:
                f = self.path.open("rb")
            except OSError as e:
                self.error = str(e)
                return None
            self.error = None
            gen = _generation(f)
            if gen is None:
                f.close()
                return None
            self._current = _Reader(f, gen, self._offsets.get(gen, 0), rotated=False)
            self._active = gen
            self._gone = False
        return self._current

    def check(self) -> str | None:
        """Follow a rotation; or what happened to the file, once, when it was tampered with.

        Call when `read` has nothing more to give.
        """
        tampered, self._tampered = self._tampered, None
        if tampered or self._current is None:
            return tampered
        cur = self._current
        try:
            st = self.path.stat()
        except FileNotFoundError:
            st = None
        if st is not None and self._still_followed(st, cur):
            return None
        if self._copy_of(cur.gen) is not None:
            self._rotate(st is not None and st.st_ino == cur.inode)
            return None
        now = self._clock()
        self._suspect_since = self._suspect_since or now
        if now - self._suspect_since < GRACE:
            return None
        if st is None:
            self._tamper("disappeared")
        elif st.st_size < cur.offset:
            self._tamper("shrank")
        else:
            self._tamper("was replaced")
        self._release()
        tampered, self._tampered = self._tampered, None
        return tampered

    def _still_followed(self, st: os.stat_result, cur: _Reader) -> bool:
        if st.st_size < cur.offset:
            return False
        if st.st_ino == cur.inode:
            self._suspect_since = None
            return True
        if generation(self.path) == cur.gen:  # saved again by an editor
            self._release()
            return True
        return False

    def _rotate(self, copied: bool) -> None:
        cur = self._current
        assert cur is not None
        self._suspect_since = None
        self._current = None
        if copied:  # copytruncate: the end of the old content is in the copy
            self._backlog.append(cur.gen)
            cur.close()
        else:
            if self._drained is not None:
                self._drained.close()
            self._drained = cur
            self._drain_until = self._clock() + DRAIN

    def _release(self) -> None:
        if self._current is not None:
            self._current.close()
        self._current = None
        self._suspect_since = None

    def _tamper(self, what: str) -> None:
        self._tampered = what
        self._gone = True
        # What is left may hold lines already read, at other offsets.
        self.skip_until = self.last_at
        gen = generation(self.path)
        if gen is not None and gen in self._offsets:
            size = self.path.stat().st_size
            self._offsets[gen] = min(self._offsets[gen], size)

    def status(self) -> tuple[str, str]:
        if self._gone and self._current is None:
            return "failed", f"{self.path} disappeared"
        if self.error is not None:
            return "failed", self.error
        return "running", str(self.path)

    def history(self, since: float, until: float) -> "FileHistory":
        return FileHistory(self.path, self._offsets, since)

    def close(self) -> None:
        for reader in (self._current, self._drained):
            if reader is not None:
                reader.close()


class FileHistory(History):
    """What a followed file and its rotated copies hold, up to where it is followed."""

    def __init__(self, path: Path, followed: dict[str, int], since: float) -> None:
        self._path = path
        self._followed = followed
        self._ends: dict[str, int | None] = {}
        copies = rotated(path)
        for p in copies:
            gen = generation(p)
            # One last written before the period cannot hold any of it.
            if gen is not None and p.stat().st_mtime >= since:
                # One put back by hand was never followed: all of it.
                self._ends[gen] = followed.get(gen)
        current = generation(path)
        if current is not None and current in followed:
            self._ends[current] = followed[current]
        if not copies and current is None:
            path.open("rb").close()  # says why, if it cannot be read
        self._read: dict[str, int] = {}

    @property
    def generations(self) -> set[str]:
        return set(self._ends)

    def batches(self) -> Iterator[list[Line]]:
        """Oldest first, ending with an empty one."""
        for gen, end in self._ends.items():
            # By generation: a rotation may rename the copies meanwhile.
            paths = [*rotated(self._path), self._path]
            path = next((p for p in paths if generation(p) == gen), None)
            if path is None:
                continue
            reader = _Reader(_open(path), gen, 0, rotated=path != self._path)
            try:
                while end is None or reader.offset < end:
                    lines = reader.read(BATCH)
                    if end is not None:
                        lines = [
                            x for x in lines if int(x.position.rpartition(":")[2]) < end
                        ]
                    if not lines:
                        break
                    yield lines
                self._read[gen] = reader.offset
            finally:
                reader.close()
        yield []

    def done(self) -> None:
        """Restored copies are now known: a restart must not read them again."""
        for gen, offset in self._read.items():
            self._followed.setdefault(gen, offset)
