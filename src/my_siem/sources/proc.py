"""/proc: the processes that run right now, with or without auditd."""

import os
from dataclasses import dataclass
from pathlib import Path

from my_siem.flogs.record import (
    COMMAND_LINE,
    PID,
    PROCESS_USER,
    USER,
    Record,
    make,
)
from my_siem.sources.audit import MAX_COMMAND, UNSET, name_of

PROC = Path("/proc")
_TICKS = os.sysconf("SC_CLK_TCK")
_KERNEL_THREAD = 0x00200000  # PF_KTHREAD
_ENDED = {"Z", "X"}


@dataclass(frozen=True)
class _Stat:
    name: str
    state: str
    parent: int
    flags: int
    started: float


class Processes:
    def __init__(self, proc: Path = PROC) -> None:
        self._proc = proc

    def boot_time(self) -> float:
        """Raises OSError or ValueError when /proc does not tell it."""
        for line in (self._proc / "stat").read_text().splitlines():
            if line.startswith("btime "):
                return float(line.split()[1])
        raise ValueError(f"no btime in {self._proc / 'stat'}")

    def started(self, pid: int, boot: float) -> float | None:
        """When the process started, or None when it does not run."""
        stat = self._stat(pid, boot)
        return None if stat is None or stat.state in _ENDED else stat.started

    def running(self, boot: float) -> list[Record]:
        pids = [int(p) for p in os.listdir(self._proc) if p.isdigit()]
        return [r for pid in pids if (r := self._record(pid, boot)) is not None]

    def _stat(self, pid: int, boot: float) -> _Stat | None:
        try:
            text = (self._proc / str(pid) / "stat").read_text("utf-8", "replace")
            # The name is chosen by the program, and may hold spaces and parentheses.
            head, _, tail = text.rpartition(")")
            f = tail.split()
            started = round(boot + int(f[19]) / _TICKS, 2)
            return _Stat(head.partition("(")[2], f[0], int(f[1]), int(f[6]), started)
        except (OSError, ValueError, IndexError):
            return None  # it ended meanwhile

    def _record(self, pid: int, boot: float) -> Record | None:
        stat = self._stat(pid, boot)
        if stat is None or stat.state in _ENDED or stat.flags & _KERNEL_THREAD:
            return None
        folder = self._proc / str(pid)
        try:
            status = (folder / "status").read_text("utf-8", "replace")
            uid = status.partition("\nUid:")[2].split(maxsplit=1)[0]
            with (folder / "cmdline").open("rb") as f:
                raw = f.read(MAX_COMMAND)
        except (OSError, IndexError):
            return None
        user = name_of(uid)
        command = raw.rstrip(b"\0 ").replace(b"\0", b" ").decode("utf-8", "replace")
        attributes = {
            PID: pid,
            "process.parent_pid": stat.parent,
            "process.executable.name": stat.name,
            COMMAND_LINE: command or f"[{stat.name}]",
            USER: self._login_user(folder),
            PROCESS_USER: user,
        }
        body = f"{user} runs {command or stat.name}"
        return make("siem.process.running", stat.started, body, attributes)

    @staticmethod
    def _login_user(folder: Path) -> str | None:
        try:
            uid = (folder / "loginuid").read_text().strip()
        except OSError:
            return None  # a kernel built without audit
        return None if uid in UNSET else name_of(uid)
