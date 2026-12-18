"""journald, on hosts where rsyslog does not write auth.log and kern.log."""

import hashlib
import json
import queue
import subprocess
import threading
import time
from collections.abc import Iterator, Sequence
from typing import Any, NamedTuple

from my_siem.sources.source import History, Source
from my_siem.sources.syslog import Message

# The facilities rsyslog files in auth.log (auth, authpriv), and what it files in kern.log.
LOGIN_FILTERS = ("SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10")
KERNEL_FILTERS = ("_TRANSPORT=kernel",)
RETRY = 30.0
BATCH = 2000
# Entries this recent may not have been followed yet: they are not read again.
SETTLE = 60.0


class Entry(NamedTuple):
    message: Message
    position: str
    cursor: str


def parse_entry(line: str) -> Entry | None:
    """One `journalctl --output=json` entry, timed to the microsecond."""
    try:
        entry = json.loads(line)
        text = entry["MESSAGE"]
        if isinstance(text, list):  # journald's form for a message that is not UTF-8
            text = bytes(text).decode("utf-8", "replace")
        at = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
        pid = entry.get("_PID") or entry.get("SYSLOG_PID")
        cursor = entry["__CURSOR"]
        tag = entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or ""
        message = Message(at, tag, int(pid) if pid else None, str(text))
    except (ValueError, KeyError, TypeError):
        return None
    digest = hashlib.sha256(cursor.encode()).hexdigest()[:24]
    return Entry(message, f"journal:{digest}", cursor)


class Journal(Source):
    def __init__(
        self, matches: Sequence[str], saved: dict[str, Any] | None = None
    ) -> None:
        saved = saved or {}
        self.last_at: float | None = saved.get("last_at")
        self.skip_until: float | None = None
        self.error: str | None = None
        self._matches = matches
        self._cursor: str | None = saved.get("cursor")
        self._lines: queue.Queue[str] = queue.Queue(10_000)
        self._process: subprocess.Popen[str] | None = None
        self._retry_at = 0.0

    def state(self) -> dict[str, Any]:
        return {"cursor": self._cursor, "last_at": self.last_at}

    def _start(self) -> None:
        self._retry_at = time.monotonic() + RETRY
        cmd = ["journalctl", "--follow", "--no-tail", "--output=json"]
        if self._cursor is not None:
            cmd.append(f"--after-cursor={self._cursor}")
        try:
            process = subprocess.Popen(
                [*cmd, *self._matches],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",
            )
        except OSError as e:
            self.error = str(e)
            return
        self.error = None
        self._process = process
        threading.Thread(target=self._pump, args=(process,), daemon=True).start()

    def _pump(self, process: subprocess.Popen[str]) -> None:
        assert process.stdout is not None
        for line in process.stdout:
            self._lines.put(line)

    def read(self, limit: int) -> list[Entry]:
        if self._process is not None and self._process.poll() is not None:
            self.error = f"journalctl stopped (exit {self._process.returncode})"
            self._process = None
        if self._process is None and time.monotonic() >= self._retry_at:
            self._start()
        entries: list[Entry] = []
        while len(entries) < limit:
            try:
                entry = parse_entry(self._lines.get_nowait())
            except queue.Empty:
                break
            if entry is not None:
                entries.append(entry)
                self._cursor = entry.cursor
        return entries

    def check(self) -> str | None:
        return None

    def status(self) -> tuple[str, str]:
        return ("running", "journald") if self.error is None else ("failed", self.error)

    def history(self, since: float, until: float) -> "JournalHistory":
        return JournalHistory(self._matches, since, until - SETTLE)

    def close(self) -> None:
        if self._process is not None:
            self._process.terminate()
            self._process.wait()


class JournalHistory(History):
    def __init__(self, matches: Sequence[str], since: float, until: float) -> None:
        self._command = [
            "journalctl",
            "--output=json",
            f"--since=@{int(since)}",
            f"--until=@{int(until)}",
            *matches,
        ]

    @property
    def generations(self) -> frozenset[str]:
        return frozenset({"journal"})

    def batches(self) -> Iterator[list[Entry]]:
        """Oldest first, ending with an empty one."""
        with subprocess.Popen(
            self._command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
        ) as process:
            assert process.stdout is not None
            entries = []
            for line in process.stdout:
                entry = parse_entry(line)
                if entry is not None:
                    entries.append(entry)
                if len(entries) == BATCH:
                    yield entries
                    entries = []
        yield entries
        yield []
        if process.returncode:
            raise OSError(f"journalctl stopped (exit {process.returncode})")

    def done(self) -> None:
        """Nothing to remember: journald has no rotated copies to put back."""
