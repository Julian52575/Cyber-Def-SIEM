"""The backend process: reads every source, and is the only one to write the flogs."""

import fcntl
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from typing import IO, Any

from my_siem.active import Sessions
from my_siem.clock import hour_start
from my_siem.config import AUTO, JOURNALD, LOCALHOST, Config, Layout, to_json
from my_siem.detect import Detector
from my_siem.entry import Entry
from my_siem.flogs.files import MB, SETTLE, FlogStore, list_flogs, read_raw
from my_siem.flogs.migrate import Batch, Claims, migrate
from my_siem.flogs.record import (
    ALERT,
    PID,
    POSITION,
    USER,
    Record,
    at_of,
    fragment,
)
from my_siem.flogs.search import Query, Searcher
from my_siem.importer import Importer
from my_siem.metrics import METRICS
from my_siem.parsers import Parsed, Parsers
from my_siem.sources.access_log import resolve_access_log
from my_siem.sources.audit import AuditdWatch
from my_siem.sources.journal import KERNEL_FILTERS, LOGIN_FILTERS, Journal
from my_siem.sources.packets import Capture
from my_siem.sources.proc import PROC, Processes
from my_siem.sources.source import Source
from my_siem.sources.tail import LogFile
from my_siem.state import ActiveFile, State, write_json
from my_siem.version import VERSION

logger = logging.getLogger(__name__)

AUTH_LOG = Path("/var/log/auth.log")
KERN_LOG = Path("/var/log/kern.log")
# Lines read from one source before the others, and the packets, get their turn.
BATCH = 2000
IDLE = 1.0
SAVE_EVERY = 5.0
# With the wait between two turns, the list of what is active stays under 5 seconds old.
ACTIVE_EVERY = 3.0
AUDITD_EVERY = 10.0
RESTART_FRONTEND = 5.0
# A frontend that misses this many checks in a row hangs. It also gets that long to start.
CHECK_FRONTEND = 10.0
MAX_MISSED = 3
MAX_REQUESTS = 65536
# Files written this long before the last save may hold what was read after it.
SAVE_MARGIN = 10.0
DAY = 86400.0
LOGIN_SEARCH = 30 * DAY

_POSITION = re.compile(rb'"siem\.source\.position":"([^"]+)"')
_EVENT = re.compile(rb'"event_name":"([^"]+)"')


@dataclass
class _Feed:
    name: str
    source: Source
    parse: Callable[[Any], Parsed]
    path: str


def _journald_available() -> bool:
    return shutil.which("journalctl") is not None and any(
        Path(p).is_dir() for p in ("/run/log/journal", "/var/log/journal")
    )


def _source(
    setting: str,
    default: Path,
    matches: tuple[str, ...],
    saved: Any,
    clock: Callable[[], float],
) -> Source:
    if setting == JOURNALD or (
        setting == AUTO and not default.exists() and _journald_available()
    ):
        return Journal(matches, saved)
    return LogFile(default if setting == AUTO else Path(setting), saved, clock)


class Backend:
    def __init__(
        self,
        layout: Layout,
        config: Config,
        gid: int | None = None,
        clock: Callable[[], float] = time.time,
        proc: Path = PROC,
    ) -> None:
        self.layout = layout
        self.config = config
        self._gid = gid
        self._clock = clock
        self._started = clock()
        self.store = FlogStore(
            layout.flogs, config.flog_max_mb * MB, config.flog_keep_mb * MB, gid
        )
        layout.state.parent.mkdir(parents=True, exist_ok=True)
        self._lock = self._take_lock()
        try:
            self.state = State.load(layout.state)
        except (OSError, ValueError, KeyError, TypeError) as e:
            # Every flog is then checked, so nothing is lost but the counts.
            logger.warning("reading the sources again from the start: %s", e)
            self.state = State()
        self._resumed = bool(self.state.sources)
        self._processes = Processes(proc)
        self._active = ActiveFile(layout.active, gid)
        self._sessions = self._open_sessions()
        self._searcher = Searcher(layout.flogs)
        self.detector = Detector(config)
        self._parsers = Parsers(
            config, clock, lambda *x: self._find_login(*x) if self._resumed else None
        )
        self._audit = self._parsers.audit
        self._feeds = self._make_feeds()
        self._capture = Capture(config.packet)
        self._auditd = AuditdWatch()
        self.auditd_running = self._auditd.running()
        # What the last run wrote after its last save: not to be written again.
        self._seen = self._written_since_save()
        self._warm_up()
        self._batch: defaultdict[str, list[Record]] = defaultdict(list)
        self._migration: Iterator[Batch] | None = migrate(
            layout.prototype_logs, self.state.migration.setdefault("files", {})
        )
        # Only a siem that already read the logs can have what the prototype has.
        self._own = Claims(layout.flogs, migrated=False) if self._resumed else None
        self._migrated = Claims(layout.flogs, migrated=True)
        self.importer = Importer(
            layout,
            config,
            {f.name: (f.source, f.path) for f in self._feeds},
            self.store,
            self._find_login,
            self._keep_imported,
            self.state.counts,
            clock,
            gid,
        )
        self._dirty = True
        self._caught_up = False
        self._error: str | None = None
        self._next_save = self._next_auditd = self._next_active = 0.0
        self._swept: int | None = None
        self._cpu = (time.monotonic(), time.process_time())
        self._cpu_percent = 0.0

    def _take_lock(self) -> IO[str]:
        lock = self.layout.lock.open("w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            raise RuntimeError(
                f"another backend already writes to {self.layout.root}"
            ) from None
        return lock

    # --- sources --------------------------------------------------------------

    def _make_feeds(self) -> list[_Feed]:
        cfg, saved = self.config.sources, self.state.sources
        access = resolve_access_log(cfg.access_log)
        parse = self._parsers.of
        feeds = [
            _Feed(
                "auth_log",
                _source(
                    cfg.auth_log,
                    AUTH_LOG,
                    LOGIN_FILTERS,
                    saved.get("auth_log"),
                    self._clock,
                ),
                parse["auth_log"],
                cfg.auth_log if cfg.auth_log != AUTO else str(AUTH_LOG),
            ),
            _Feed(
                "access_log",
                LogFile(access, saved.get("access_log"), self._clock),
                parse["access_log"],
                str(access),
            ),
            _Feed(
                "audit_log",
                LogFile(Path(cfg.audit_log), saved.get("audit_log"), self._clock),
                parse["audit_log"],
                cfg.audit_log,
            ),
            _Feed(
                "kern_log",
                _source(
                    cfg.kern_log,
                    KERN_LOG,
                    KERNEL_FILTERS,
                    saved.get("kern_log"),
                    self._clock,
                ),
                parse["kern_log"],
                cfg.kern_log if cfg.kern_log != AUTO else str(KERN_LOG),
            ),
        ]
        return feeds

    # --- resuming -------------------------------------------------------------

    def _read_before(self, position: str) -> bool:
        """Whether the saved state counts this position as read."""
        gen, _, offset = position.rpartition(":")
        for saved in self.state.sources.values():
            end = saved.get("offsets", {}).get(gen)
            if end is not None:
                return int(offset) < end
        return False

    def _written_since_save(self) -> set[tuple[str, str]]:
        seen: set[tuple[str, str]] = set()
        since = self.state.saved_at - SAVE_MARGIN
        for metric in METRICS:
            for f in list_flogs(self.layout.flogs, metric):
                if f.path.stat().st_mtime >= since:
                    seen.update(self._not_counted(f.path))
        return seen

    def _not_counted(self, path: Path) -> Iterator[tuple[str, str]]:
        """Name and position of the entries of a flog the saved state does not count."""
        for line in read_raw(path):
            position, name = _POSITION.search(line), _EVENT.search(line)
            if position is None or name is None:
                continue
            where = position[1].decode()
            if where.startswith("journal:") or not self._read_before(where):
                yield name[1].decode(), where

    def _warm_up(self) -> None:
        """Bring the detectors and ssh connections back to where the last run left them."""
        if not self._resumed:
            return
        cfg = self.config
        spans = {
            "ssh": max(cfg.ssh.bruteforce_memory, DAY),
            "http": cfg.http.window,
            "https": cfg.http.window,
            "user": cfg.user_activity.failed_passwords_window,
            "packet": cfg.packet.window,
        }
        records = []
        for metric, span in spans.items():
            since = self.state.saved_at - span
            for f in list_flogs(self.layout.flogs, metric, since):
                for line in read_raw(f.path):
                    r = json.loads(line)
                    position = r["attributes"].get(POSITION, "")
                    if at_of(r) >= since and (r["event_name"], position) not in (
                        self._seen
                    ):
                        records.append(r)
        for r in sorted(records, key=lambda r: str(r["timestamp"])):
            self._parsers.connections.learn(r)
            self.detector.feed(r)

    def _open_sessions(self) -> Sessions:
        if self.state.sessions is None:
            self.state.sessions = Sessions()
            try:
                boot = self._processes.boot_time()
            except (OSError, ValueError):
                return self.state.sessions  # none could be confirmed
            # No session outlives a reboot.
            since = max(boot, self._clock() - LOGIN_SEARCH)
            self.state.sessions.replay(self.layout.flogs, since)
        return self.state.sessions

    def _find_login(self, pid: int, user: str, at: float) -> Record | None:
        """The login a session entry belongs to, when it is older than what is in memory."""
        groups = (
            (fragment("event_name", "siem.ssh.login_success"),),
            (fragment(PID, pid) + b",", fragment(PID, pid) + b"}"),
            (fragment(USER, user),),
        )
        query = Query(at - LOGIN_SEARCH, at + 1, groups)
        rows = self._searcher.search(["ssh"], query, limit=1).rows
        return rows[0][1] if rows else None

    # --- one turn -------------------------------------------------------------

    def step(self) -> bool:
        """Read what is new and write it; whether there is more to read right now."""
        if not self._flush():
            return False
        more = False
        if self._caught_up and self.importer.step():
            more = self._dirty = True
        packets = self._capture.drain(BATCH)
        for record in packets:
            self._take(Entry("packet", record), None)
        more |= len(packets) == BATCH
        if self._migration is not None:
            self._migrate(self._migration)
            more = True
        else:
            more |= self._read_feeds()
        self._flush()
        self._periodic(more)
        return more

    def _migrate(self, batches: Iterator[Batch]) -> None:
        migration = self.state.migration
        batch = next(batches, None)
        if batch is None:
            self._migration = self._own = None
            return  # the sources were waiting for it
        for position, entry in batch.entries:
            metric, r = entry
            if (
                self._own is not None
                and metric in {"ssh", "http"}
                and self._own.claim(metric, r)
            ):
                continue
            r["attributes"][POSITION] = position
            migration["until"] = max(migration.get("until", 0.0), at_of(r))
            self._keep(entry)
        # Saved together with the counts of these entries.
        migration["files"][batch.stem] = batch.read

    def _read_feed(self, feed: _Feed) -> bool:
        """Whether there is more to read from it right now."""
        lines = feed.source.read(BATCH)
        for line in lines:
            for position, entry in feed.parse(line):
                self._take_from(feed.source, position, entry)
        if feed.name == "audit_log":
            for position, entry in self._audit.flush():
                self._take_from(feed.source, position, entry)
        self._dirty |= bool(lines)
        return len(lines) == BATCH

    def _read_feeds(self) -> bool:
        for feed in self._feeds:
            if self._read_feed(feed):
                return True  # in order: catch up with this one before the next
            tampered = feed.source.check()
            if tampered is not None:
                self._keep(self.detector.tampered(feed.path, tampered, self._clock()))
        if not self._caught_up:
            self._caught_up = True
            self._seen.clear()
            self.store.compress_closed()
            # The pages say it is catching up, and lack sessions, until then.
            self._next_save = self._next_active = 0.0
        return False

    def _take_from(self, source: Source, position: str, entry: Entry) -> None:
        at = at_of(entry.record)
        if source.skip_until is not None and at <= source.skip_until:
            return
        source.last_at = max(at, source.last_at or 0.0)
        self._take(entry, position)

    def _take(self, entry: Entry, position: str | None) -> None:
        for metric, r in (entry, *self.detector.feed(entry.record)):
            if position is not None:
                r["attributes"][POSITION] = position
                if metric in {"ssh", "http"} and self._is_migrated(metric, r):
                    continue
            self._keep(Entry(metric, r))

    def _is_migrated(self, metric: str, r: Record) -> bool:
        until = self.state.migration.get("until", 0.0)
        if at_of(r) > until + 60:
            return False
        return self._migrated.claim(metric, r)

    def _keep_imported(self, entry: Entry) -> None:
        self._batch[entry.metric].append(entry.record)  # counted by the importer

    def _keep(self, entry: Entry) -> None:
        metric, r = entry
        name = r["event_name"]
        keys = [name, "alerts"] if name.startswith(ALERT) else [name]
        self.state.counts[metric].add(keys, at_of(r), self._clock())
        self._sessions.feed(r)
        self._dirty = True
        if (name, r["attributes"].get(POSITION)) not in self._seen:
            self._batch[metric].append(r)

    def _flush(self) -> bool:
        """Write the batch. On failure (disk full...) it waits, and so do the sources."""
        now = self._clock()
        try:
            for metric, records in self._batch.items():
                if records:
                    self.store.write(metric, records, now)
                    if self.store.bytes[metric] > self.store.max_bytes:
                        self.store.trim(metric, now)
        except OSError as e:
            if self._error is None:
                logger.warning("cannot write the flogs, trying again: %s", e)
            self._error = str(e)
            self._write_status()
            return False
        self._error = None
        return True

    def _periodic(self, busy: bool) -> None:
        now = self._clock()
        if now >= self._next_auditd:
            self._next_auditd = now + AUDITD_EVERY
            self.auditd_running = self._auditd.running()
        if now >= self._next_active:
            self._next_active = now + ACTIVE_EVERY
            self._write_active(now)
        # Not while catching up, which fills closed hours.
        hour = hour_start(now - SETTLE)
        if not busy and hour != self._swept:
            self._swept = hour
            try:
                self.store.sweep(list(METRICS), now)
            except OSError as e:
                logger.warning("cannot compress or delete flogs: %s", e)
        if now >= self._next_save and not self._audit.pending:
            self._next_save = now + SAVE_EVERY
            self.save()
            self._write_status()

    def _write_active(self, now: float) -> None:
        try:
            boot = self._processes.boot_time()
            processes = self._processes.running(boot)
            self._sessions.confirm(self._processes, boot)
        except (OSError, ValueError) as e:
            # The list then gets old, and the page says so.
            logger.warning("cannot list what is active: %s", e)
            return
        lists = {m: self._sessions.of(m) for m in ("user", "ssh")}
        lists |= {"processes": processes, "packet": self._capture.active()}
        self._active.write(lists, now)

    def save(self) -> None:
        """Only once everything read is written: the state says where to resume."""
        if self._dirty and not any(self._batch.values()):
            if self._migration is None:
                for feed in self._feeds:
                    self.state.sources[feed.name] = feed.source.state()
            try:
                self.state.save(self.layout.state, self._clock(), self._gid)
                self._dirty = False
            except OSError as e:
                logger.warning("cannot save %s: %s", self.layout.state, e)

    def status(self) -> dict[str, Any]:
        wall, cpu = time.monotonic(), time.process_time()
        if wall - self._cpu[0] >= 1:
            self._cpu_percent = 100 * (cpu - self._cpu[1]) / (wall - self._cpu[0])
            self._cpu = (wall, cpu)
        sources = {f.name: f.source.status() for f in self._feeds}
        sources["packets"] = self._capture.status()
        if not self.auditd_running:
            sources["audit_log"] = ("off", "auditd is not running")
        if self._error is not None:
            sources["flogs"] = ("failed", self._error)
        activity = "running"
        if self._migration is not None:
            activity = "taking over the prototype's logs"
        elif not self._caught_up:
            activity = "catching up with the system logs"
        return {
            "version": VERSION,
            "pid": os.getpid(),
            "at": self._clock(),
            "started_at": self._started,
            "activity": activity,
            "cpu_percent": round(self._cpu_percent, 2),
            "flog_bytes": {m: self.store.bytes[m] for m in METRICS},
            "auditd": self.auditd_running,
            "access_log_scheme": self._parsers.access.has_scheme,
            "sources": {
                name: {"status": status, "detail": detail}
                for name, (status, detail) in sources.items()
            },
            "config": to_json(self.config),
        }

    def _write_status(self) -> None:
        try:
            write_json(self.layout.status, self.status(), self._gid)
        except OSError as e:
            logger.warning("cannot save %s: %s", self.layout.status, e)

    def start(self) -> None:
        self._capture.start()
        self._write_status()

    def close(self) -> None:
        for position, entry in self._audit.flush(force=True):
            self._take(entry, position)
        self._flush()
        self.save()
        self._write_status()
        for feed in self._feeds:
            feed.source.close()
        self._lock.close()


class Frontend:
    """Keeps the frontend process running next to the backend."""

    def __init__(
        self, root: Path, port: int, hosts: tuple[str, ...], address: str = LOCALHOST
    ) -> None:
        program = [sys.executable]
        if not getattr(sys, "frozen", False):
            program += ["-m", "my_siem.main"]
        self._command = [*program, "frontend", "--path", str(root), "--child"]
        self._process: subprocess.Popen[bytes] | None = None
        self._start_at = 0.0
        self._address, self._port = address, port
        # The page refuses other hosts. A pattern is refused too, which is still an answer.
        self._host = hosts[0] if hosts else address
        self._check: threading.Thread | None = None
        self._check_at = 0.0
        self._missed = 0
        self._received = b""

    def watch(self) -> None:
        now = time.monotonic()
        if self._process is not None and self._process.poll() is not None:
            logger.warning("the frontend stopped (exit %d)", self._process.returncode)
            self._close()
            self._start_at = now + RESTART_FRONTEND
        if self._process is None:
            if now >= self._start_at:
                # It stops when this pipe closes, however the backend ends.
                # The other one brings what the webpage asks for.
                self._process = subprocess.Popen(
                    self._command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    bufsize=0,
                )
                assert self._process.stdout is not None
                os.set_blocking(self._process.stdout.fileno(), False)
                self._missed = 0
                self._check_at = now + CHECK_FRONTEND
        elif self._missed >= MAX_MISSED:
            logger.warning("the frontend does not answer, killing it")
            # Not SIGTERM: a process that hangs may never handle it.
            self._process.kill()
            self._process.wait()
        elif now >= self._check_at and not (self._check and self._check.is_alive()):
            self._check_at = now + CHECK_FRONTEND
            # In a thread: waiting for the answer must not delay the entries.
            self._check = threading.Thread(
                target=self._ask, args=(self._process,), daemon=True
            )
            self._check.start()

    def _close(self) -> None:
        if self._process is not None:
            for pipe in (self._process.stdin, self._process.stdout):
                if pipe is not None:
                    pipe.close()
        self._process = None
        self._received = b""

    def requests(self) -> list[dict[str, Any]]:
        """What the webpage asked since the last call: one JSON object per line."""
        if self._process is None or self._process.stdout is None:
            return []
        try:
            self._received += os.read(self._process.stdout.fileno(), MAX_REQUESTS)
        except BlockingIOError:
            return []
        *lines, self._received = self._received.split(b"\n")
        if len(self._received) > MAX_REQUESTS:
            self._received = b""
        found = []
        for line in lines:
            try:
                data = json.loads(line)
            except ValueError:
                data = None
            if isinstance(data, dict):
                found.append(data)
            else:
                logger.warning("the frontend sent something that is not a request")
        return found

    def _ask(self, process: subprocess.Popen[bytes]) -> None:
        connection = HTTPConnection(self._address, self._port, timeout=CHECK_FRONTEND)
        try:
            connection.request("GET", "/healthz", headers={"Host": self._host})
            connection.getresponse()
            missed = 0
        except (OSError, HTTPException):
            missed = self._missed + 1
        finally:
            connection.close()
        if process is self._process:  # not one restarted meanwhile
            self._missed = missed

    def stop(self) -> None:
        if self._process is not None:
            self._process.terminate()
            try:
                self._process.wait(5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()
            self._close()


def run(layout: Layout, config: Config, gid: int | None, stop: threading.Event) -> None:
    backend = Backend(layout, config, gid)
    frontend = Frontend(layout.root, config.port, config.allowed_hosts, config.host)
    backend.start()
    try:
        while not stop.is_set():
            frontend.watch()
            for request in frontend.requests():
                backend.importer.ask(request)
            if not backend.step():
                stop.wait(IDLE)
    finally:
        frontend.stop()
        backend.close()
