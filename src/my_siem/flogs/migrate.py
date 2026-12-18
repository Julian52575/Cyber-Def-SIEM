"""Take over the prototype's logs (logs/<command>/*.jsonl, *.jsonl.gz), which are only read.

Each converted record carries its position in the prototype's file, and the state how far
each file was read, so running the migration again converts only what is new.
"""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Mapping
from hashlib import blake2b
from pathlib import Path
from typing import Any, NamedTuple

from my_siem.alerts import ALERTS, otel_severity
from my_siem.clock import HOUR, hour_start
from my_siem.entry import Entry
from my_siem.flogs.files import list_flogs, read_raw
from my_siem.flogs.record import (
    ALERT,
    CLIENT_IP,
    CLIENT_PORT,
    EVENT_ID,
    MIGRATED,
    PID,
    SEVERITY,
    SEVERITY_TEXT,
    URL_PATH,
    USER,
    Record,
    at_of,
    fragment,
    timestamp,
)
from my_siem.sources.auth import SshConnections

COMMANDS = ("ssh", "http", "https")
# Set by the prototype on the records its admin page imported from the system logs.
IMPORTED = "siem.import.source"
BATCH = 2000
HTTP_REQUEST = "siem.http.request"
_LOGINS = {
    f"siem.ssh.{k}"
    for k in ("login_success", "login_failure", "invalid_user", "logout")
}
_CAPTURED = {
    "siem.ssh.connection.opened": ("siem.packet.opened", "ssh"),
    "siem.ssh.connection.closed": ("siem.packet.closed", "ssh"),
    HTTP_REQUEST: ("siem.packet.http_request", "http"),
    "siem.http.response": ("siem.packet.http_reply", "http"),
    "siem.https.client_hello": ("siem.packet.tls_hello", "https"),
    "siem.https.not_tls": ("siem.packet.not_tls", "https"),
    "siem.https.plaintext_http": ("siem.packet.not_tls", "https"),
}
_RENAMED = {
    "siem.ssh.connection.duration": "siem.packet.duration",
    "siem.ssh.connection.packets": "siem.packet.packets",
    "siem.ssh.connection.bytes": "siem.packet.bytes",
    "siem.ssh.connection.reset": "siem.packet.reset",
    "siem.https.legacy_tls": "siem.packet.legacy_tls",
}


def prototype_files(root: Path) -> list[tuple[str, str, Path]]:
    """(command, name without .gz, path) of every log file, oldest first.

    Earlier prototypes named them <command>.jsonl, then <command>.<hour>Z.jsonl.
    """
    found: dict[tuple[str, str], Path] = {}
    for command in COMMANDS:
        pattern = re.compile(rf"^{command}(\..+)?\.jsonl(\.gz)?$")
        try:
            names = sorted((root / command).iterdir())
        except (FileNotFoundError, NotADirectoryError):
            continue
        for p in names:
            if pattern.match(p.name):
                # Both exist after an interrupted compression; the plain one is whole.
                found.setdefault((command, p.name.removesuffix(".gz")), p)
    return [(command, stem, p) for (command, stem), p in found.items()]


class _Logins:
    """What an ssh entry depends on: the ones before it, in every ssh file."""

    def __init__(self) -> None:
        self._connections = SshConnections()
        self._open: dict[tuple[Any, ...], str] = {}
        self._lines: set[bytes] = set()

    def is_repeated(self, line: bytes, record: Record) -> bool:
        """The prototype read auth.log again when it restarted."""
        if at_of(record).is_integer():
            return False  # without microseconds, two events can look the same
        key = blake2b(line, digest_size=16).digest()
        if key in self._lines:
            return True
        self._lines.add(key)
        return False

    def event(self, name: str, a: Mapping[str, Any], at: float) -> str:
        user, ip, port = a.get(USER, ""), a.get(CLIENT_IP, ""), a.get(CLIENT_PORT, 0)
        key = (user, ip, port)
        # The prototype logged a logout under the PID of another sshd process.
        if name == "siem.ssh.logout" and key in self._open:
            return self._open.pop(key)
        event = self._connections.seen(a.get(PID, 0), user, ip, port, at).event
        if name == "siem.ssh.login_success":
            self._open[key] = event
        return event


def convert(command: str, old: Record, logins: _Logins) -> Entry | None:
    """The flog of a prototype record, or None for its own messages (started...)."""
    name: str = old["event_name"]
    a: dict[str, Any] = dict(old.get("attributes") or {})
    new = {**old, "attributes": a}
    if len(old["timestamp"]) != 27:
        new["timestamp"] = timestamp(at_of(old))
    a[MIGRATED] = True
    if name.startswith(ALERT):
        return _convert_alert(name.removeprefix(ALERT), new)
    if name in _LOGINS:
        a[EVENT_ID] = logins.event(name, a, at_of(old))
        return Entry("ssh", _clean(new))
    if command == "http" and IMPORTED in a:
        if name == "siem.http.response":
            new["event_name"] = "siem.http.reply"
        elif name != HTTP_REQUEST:
            return None
        return Entry("http", _clean(new))
    return _convert_captured(name, new) if name in _CAPTURED else None


def _convert_alert(alert: str, new: Record) -> Entry | None:
    kind = ALERTS.get(alert)
    if kind is None:
        return None
    new["attributes"][SEVERITY] = kind.severity
    new["severity_number"] = otel_severity(kind.severity)
    new["severity_text"] = SEVERITY_TEXT[new["severity_number"]]
    return Entry(kind.metric, _clean(new))


def _convert_captured(name: str, new: Record) -> Entry:
    a = new["attributes"]
    new["event_name"], app = _CAPTURED[name]
    a["network.protocol.name"] = app
    if name == "siem.https.plaintext_http":
        a["siem.packet.plaintext_http"] = True
    for before, after in _RENAMED.items():
        if before in a:
            a[after] = a.pop(before)
    a.pop("siem.http.rules", None)
    return Entry("packet", _clean(new))


def _clean(r: Record) -> Record:
    """Only the fields of the flog format, in its order."""
    r["attributes"] = {k: v for k, v in r["attributes"].items() if v is not None}
    keys = ("timestamp", "severity_number", "severity_text", "event_name", "body")
    return {**{k: r.get(k) for k in keys}, "attributes": r["attributes"]}


def _same_moment(request: Record, r: Record) -> bool:
    return bool(
        request["timestamp"] == r["timestamp"]
        and request["attributes"].get(CLIENT_IP) == r["attributes"].get(CLIENT_IP)
    )


def _is_reply_to(request: Record, r: Record) -> bool:
    return r["event_name"] == "siem.http.reply" and _same_moment(request, r)


class _Replies:
    """Holds an imported request until its reply, which the prototype logged apart.

    The alerts the request raised may come between the two.
    """

    def __init__(self) -> None:
        self._held: list[tuple[str, Entry]] = []

    @property
    def waiting(self) -> bool:
        return bool(self._held)

    def add(self, position: str, entry: Entry | None) -> list[tuple[str, Entry]]:
        """What is complete once `entry` was read."""
        if entry is None:
            return self.flush()
        r = entry.record
        if self._held:
            request = self._held[0][1].record
            if _is_reply_to(request, r):
                key = "http.response.status_code"
                request["attributes"][key] = r["attributes"].get(key)
                return self.flush()
            if r["event_name"].startswith(ALERT) and _same_moment(request, r):
                self._held.append((position, entry))
                return []
        ready = self.flush()
        if r["event_name"] == HTTP_REQUEST:
            self._held = [(position, entry)]
            return ready
        return [*ready, (position, entry)]

    def flush(self) -> list[tuple[str, Entry]]:
        ready, self._held = self._held, []
        return ready


class Batch(NamedTuple):
    entries: list[tuple[str, Entry]]
    stem: str
    # [offset, size] of the file, to be saved once the entries are handled.
    read: list[int]


def migrate(root: Path, files: Mapping[str, list[int]]) -> Iterator[Batch]:
    """What `files`, the `read` of each file's last batch, does not cover yet."""
    logins = _Logins()
    found = prototype_files(root)
    ssh = [(stem, path) for command, stem, path in found if command == "ssh"]
    if any(_is_new(stem, path, files) for stem, path in ssh):
        for stem, path in ssh:
            _learn(path, files.get(stem, [0, -1])[0], logins)
    for command, stem, path in found:
        if _is_new(stem, path, files):
            yield from _migrate_file(command, stem, path, files, logins)


def _is_new(stem: str, path: Path, files: Mapping[str, list[int]]) -> bool:
    return stem not in files or files[stem][1] != path.stat().st_size


def _learn(path: Path, until: int, logins: _Logins) -> None:
    """Take over what an earlier run read of an ssh file, up to `until`."""
    offset = 0
    for line in read_raw(path):
        if offset >= until:
            return
        offset += len(line)
        _read("ssh", line, logins)


def _read(command: str, line: bytes, logins: _Logins) -> Entry | None:
    """The entry of a line, or None for one that is not migrated."""
    try:
        record = json.loads(line)
        if not record.get("event_name"):
            return None
        if command == "ssh" and logins.is_repeated(line, record):
            return None
        return convert(command, record, logins)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None  # a line cut short by a crash


def _migrate_file(
    command: str,
    stem: str,
    path: Path,
    files: Mapping[str, list[int]],
    logins: _Logins,
) -> Iterator[Batch]:
    size = path.stat().st_size
    offset = files.get(stem, [0, -1])[0]
    batch: list[tuple[str, Entry]] = []
    replies = _Replies()
    for line in read_raw(path, offset):
        position = f"{stem}:{offset}"
        offset += len(line)
        batch += replies.add(position, _read(command, line, logins))
        # Not with a request waiting: it would be lost if the siem stopped here.
        if len(batch) >= BATCH and not replies.waiting:
            yield Batch(batch, stem, [offset, -1])
            batch = []
    yield Batch(batch + replies.flush(), stem, [offset, size])


def content(r: Record) -> tuple[Any, ...]:
    """What tells one log line from another, however the record was made."""
    a, name = r["attributes"], r["event_name"]
    keys: tuple[str, ...]
    if name == HTTP_REQUEST:
        keys = (CLIENT_IP, "http.request.method", URL_PATH, "url.query")
    else:
        keys = (USER, CLIENT_IP, CLIENT_PORT)
    # The prototype took logouts from another line, logged at another moment.
    at = 0 if name == "siem.ssh.logout" else int(at_of(r))
    return (name, at, *(a.get(k) for k in keys))


class Claims:
    """Matches entries with the same ones already in the flogs under another position.

    The system logs may still hold lines the prototype had already recorded. Each
    recorded entry matches only once, so identical lines stay as many as they were.
    """

    def __init__(self, root: Path, migrated: bool) -> None:
        """Look among the `migrated` records, or among the others."""
        self._root = root
        self._wanted: Callable[[bytes], bool] = lambda line: (
            (fragment(MIGRATED, True) in line) == migrated
        )
        self._entries: dict[tuple[str, int], Counter[tuple[Any, ...]]] = {}
        self._alerts: dict[tuple[str, int], defaultdict[Any, list[float]]] = {}

    def _load(self, metric: str, hour: int) -> None:
        if (metric, hour) in self._entries:
            return
        entries: Counter[tuple[Any, ...]] = Counter()
        alerts: defaultdict[Any, list[float]] = defaultdict(list)
        for f in list_flogs(self._root, metric, hour, hour + HOUR):
            for line in filter(self._wanted, read_raw(f.path)):
                r = json.loads(line)
                if r["event_name"].startswith(ALERT):
                    key = (r["event_name"], r["attributes"].get(CLIENT_IP))
                    alerts[key].append(at_of(r))
                else:
                    entries[content(r)] += 1
        self._entries[(metric, hour)] = entries
        self._alerts[(metric, hour)] = alerts

    def claim(self, metric: str, r: Record, window: float = 60.0) -> bool:
        """True if `r` is already recorded. An alert is, within `window` seconds of one
        of the same name and address: counting may have started at another entry."""
        at = at_of(r)
        hour = hour_start(at)
        if r["event_name"].startswith(ALERT):
            key = (r["event_name"], r["attributes"].get(CLIENT_IP))
            for h in (hour, hour - HOUR, hour + HOUR):
                self._load(metric, h)
                times = self._alerts[(metric, h)].get(key, [])
                near = [t for t in times if abs(t - at) <= window]
                if near:
                    times.remove(min(near, key=lambda t: abs(t - at)))
                    return True
            return False
        self._load(metric, hour)
        entries, key = self._entries[(metric, hour)], content(r)
        if entries[key] <= 0:
            return False
        entries[key] -= 1
        return True
