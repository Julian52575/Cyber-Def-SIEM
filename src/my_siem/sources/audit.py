"""audit.log: processes started and killed, and the commands users run without sudo.

The kernel writes several lines per event, all with the same `msg=audit(<time>:<serial>)`.
"""

import pwd
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from my_siem.entry import Entry
from my_siem.flogs.record import (
    COMMAND_LINE,
    EVENT_ID,
    PID,
    PROCESS_USER,
    USER,
    make,
)

_HEADER = re.compile(
    r"^(?:node=\S+ )?type=(?P<type>\S+) msg=audit\((?P<at>\d+\.\d+):(?P<serial>\d+)\): ?"
    r"(?P<body>.*)$"
)
# Possessive, and only from the start of a word: linear on a long value without "=".
_FIELD = re.compile(r"""\b(\w++(?:\[\d++\])?)=("[^"]*"|'[^']*'|\S*)""")
_ARG = re.compile(r"^a(\d+)(?:\[(\d+)\])?$")
# auid of processes no login started (services).
UNSET = {"4294967295", "-1", "unset"}
KILL_KEY = "siem_kill"
KILL_SYSCALLS = {
    "c000003e": {"62", "200", "234"},  # x86_64
    "40000003": {"37", "238", "270"},  # i386
    "c00000b7": {"129", "130", "131"},  # aarch64
}
# An event whose end never comes is taken as complete after this long.
FLUSH_AFTER = 2.0
# How far apart auth.log and audit.log may report the same sudo command.
SUDO_MATCH = 5.0
MAX_SUDO = 20_000
MAX_COMMAND = 4096


@lru_cache(maxsize=256)
def name_of(uid: str) -> str:
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, OverflowError):
        return uid


def decode(value: str) -> str:
    """Untrusted values are quoted, or in hexadecimal when they hold odd characters."""
    if value[:1] in {'"', "'"}:
        return value[1:-1]
    if len(value) >= 2 and len(value) % 2 == 0:
        try:
            return bytes.fromhex(value).rstrip(b"\0").decode("utf-8", "replace")
        except ValueError:
            pass
    return value


@dataclass
class _Event:
    at: float
    serial: str
    position: str
    received: float
    # Fields by record type; the names an ENRICHED log adds are in capitals.
    records: dict[str, dict[str, str]] = field(default_factory=dict)


def _user(fields: dict[str, str], key: str) -> str | None:
    uid = fields.get(key)
    if uid is None or uid in UNSET:
        return None
    enriched = fields.get(key.upper())
    return decode(enriched) if enriched else name_of(uid)


def _command(execve: dict[str, str]) -> list[str]:
    args: dict[int, list[tuple[int, str]]] = {}
    for key, value in execve.items():
        m = _ARG.match(key)
        if m is not None:
            # A long argument is cut in pieces: a1[0], a1[1]...
            args.setdefault(int(m[1]), []).append((int(m[2] or 0), value))
    return [decode("".join(v for _, v in sorted(args[i]))) for i in sorted(args)]


class AuditParser:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._pending: dict[str, _Event] = {}
        # Commands auth.log already reported: (user, arguments) -> when, executable.
        self._sudo: dict[tuple[str, str], list[tuple[float, str]]] = {}
        self._sudo_count = 0

    @property
    def pending(self) -> bool:
        """Whether lines were read whose event is not complete yet."""
        return bool(self._pending)

    def sudo_command(self, user: str, command: str, at: float) -> None:
        """A command auth.log listed: audit.log has it too, and it must not count twice."""
        exe, _, args = command.partition(" ")
        if self._sudo_count >= MAX_SUDO:
            self._sudo.clear()
            self._sudo_count = 0
        self._sudo.setdefault((user, args), []).append((at, exe))
        self._sudo_count += 1

    def parse(self, line: str, position: str) -> list[tuple[str, Entry]]:
        """The entries of the event this line completes, with their position."""
        m = _HEADER.match(line.rstrip("\r\n"))
        if m is None:
            return []
        kind = m["type"]
        if kind == "EOE":
            event = self._pending.pop(m["serial"], None)
            return self._entries(event) if event else []
        if kind not in {"SYSCALL", "EXECVE", "OBJ_PID", "CWD"}:
            return []
        event = self._pending.setdefault(
            m["serial"], _Event(float(m["at"]), m["serial"], position, self._clock())
        )
        event.records.setdefault(kind, {}).update(_FIELD.findall(m["body"]))
        return []

    def flush(self, force: bool = False) -> list[tuple[str, Entry]]:
        """The events whose end did not come in time."""
        limit = self._clock() - FLUSH_AFTER
        late = [s for s, e in self._pending.items() if force or e.received <= limit]
        return [x for s in late for x in self._entries(self._pending.pop(s))]

    def _entries(self, event: _Event) -> list[tuple[str, Entry]]:
        syscall = event.records.get("SYSCALL", {})
        if not syscall or syscall.get("success") == "no":
            return []
        if "EXECVE" in event.records:
            entries = self._started(event, syscall)
        elif "OBJ_PID" in event.records and (
            decode(syscall.get("key", "")) == KILL_KEY
            or syscall.get("syscall", "")
            in KILL_SYSCALLS.get(syscall.get("arch", ""), ())
        ):
            entries = [self._killed(event, syscall)]
        else:
            entries = []
        return [(event.position, e) for e in entries]

    def _started(self, event: _Event, syscall: dict[str, str]) -> list[Entry]:
        args = _command(event.records["EXECVE"])
        command = " ".join(args)[:MAX_COMMAND]
        exe = decode(syscall.get("exe", ""))
        login, user = _user(syscall, "auid"), _user(syscall, "uid")
        cwd = event.records.get("CWD", {}).get("cwd")
        attributes = {
            PID: int(syscall.get("pid", 0)),
            "process.parent_pid": int(syscall.get("ppid", 0)),
            "process.executable.path": exe,
            COMMAND_LINE: command,
            "process.working_directory": decode(cwd) if cwd else None,
            # Who logged in, and whose rights the process has.
            USER: login,
            PROCESS_USER: user,
            EVENT_ID: f"audit-{int(event.at)}-{event.serial}",
        }
        body = f"{user} started {command or exe}"
        entries = [
            Entry("processes", make("siem.process.started", event.at, body, attributes))
        ]
        if login and not self._reported(login, args, exe, event.at):
            as_user = f" as {user}" if user != login else ""
            body = f"{login} ran{as_user}: {command or exe}"
            record = make("siem.user.command", event.at, body, attributes)
            entries.append(Entry("user", record))
        return entries

    def _reported(self, user: str, args: list[str], exe: str, at: float) -> bool:
        """Whether auth.log lists this command, being sudo itself or run by it."""
        if Path(exe).name == "sudo":
            return True
        names = {Path(exe).name, Path((args or [exe])[0]).name}
        return any(
            abs(seen - at) <= SUDO_MATCH and Path(reported).name in names
            for seen, reported in self._sudo.get((user, " ".join(args[1:])), ())
        )

    def _killed(self, event: _Event, syscall: dict[str, str]) -> Entry:
        target = event.records["OBJ_PID"]
        name, pid = decode(target.get("ocomm", "")), int(target.get("opid", 0))
        sender = decode(syscall.get("comm", ""))
        signal = int(syscall.get("a1", "0"), 16)
        if syscall.get("syscall") in {"234", "270", "131"}:  # tgkill(tgid, tid, sig)
            signal = int(syscall.get("a2", "0"), 16)
        user = _user(syscall, "uid")
        attributes = {
            PID: pid,
            "process.executable.name": name,
            USER: _user(syscall, "auid"),
            PROCESS_USER: user,
            "siem.process.signal": signal,
            "siem.process.sender.pid": int(syscall.get("pid", 0)),
            "siem.process.sender.name": sender,
            EVENT_ID: f"audit-{int(event.at)}-{event.serial}",
        }
        body = f"{user} sent signal {signal} to {name} ({pid}) from {sender}"
        return Entry(
            "processes", make("siem.process.killed", event.at, body, attributes)
        )


class AuditdWatch:
    """Whether auditd runs, from /proc alone: the bastion has no systemd to ask."""

    def __init__(self, proc: Path = Path("/proc")) -> None:
        self._proc = proc
        self._pid: str | None = None

    def running(self) -> bool:
        if self._pid is not None and self._is_auditd(self._pid):
            return True
        try:
            pids = [p.name for p in self._proc.iterdir() if p.name.isdigit()]
        except OSError:
            pids = []
        self._pid = next((p for p in pids if self._is_auditd(p)), None)
        return self._pid is not None

    def _is_auditd(self, pid: str) -> bool:
        try:
            return (self._proc / pid / "comm").read_text().strip() == "auditd"
        except (OSError, ValueError):
            return False
