"""Take over the prototype's logs (logs/<command>/*.jsonl, *.jsonl.gz), which are only read.

Each converted record carries its position in the prototype's file, and the state how far
each file was read, so running the migration again converts only what is new.
"""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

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


def convert(command: str, old: Record, connections: SshConnections) -> Entry | None:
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
        a[EVENT_ID] = connections.seen(
            a.get(PID, 0),
            a.get(USER, ""),
            a.get(CLIENT_IP, ""),
            a.get(CLIENT_PORT, 0),
            at_of(old),
        ).event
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


def _is_reply_to(request: Record, reply: Record) -> bool:
    return bool(
        reply["event_name"] == "siem.http.reply"
        and request["timestamp"] == reply["timestamp"]
        and request["attributes"].get(CLIENT_IP) == reply["attributes"].get(CLIENT_IP)
    )


class _Replies:
    """Holds an imported request until its reply, which the prototype logged apart."""

    def __init__(self) -> None:
        self.waiting: tuple[str, Entry] | None = None

    def add(self, position: str, entry: Entry | None) -> list[tuple[str, Entry]]:
        """What is complete once `entry` was read."""
        ready = self.flush()
        if entry is None:
            return ready
        if ready and _is_reply_to(ready[0][1].record, entry.record):
            key = "http.response.status_code"
            status = entry.record["attributes"].get(key)
            ready[0][1].record["attributes"][key] = status
            return ready
        if entry.record["event_name"] == HTTP_REQUEST:
            self.waiting = (position, entry)
            return ready
        return [*ready, (position, entry)]

    def flush(self) -> list[tuple[str, Entry]]:
        ready = [] if self.waiting is None else [self.waiting]
        self.waiting = None
        return ready


def migrate(
    root: Path, files: dict[str, list[int]]
) -> Iterator[list[tuple[str, Entry]]]:
    """Batches of (position, entry). `files` maps each file to [offset, size] as read so
    far, and is up to date with the batches already handled when the next one is asked."""
    connections = SshConnections()
    for command, stem, path in prototype_files(root):
        yield from _migrate_file(command, stem, path, files, connections)


def _migrate_file(
    command: str,
    stem: str,
    path: Path,
    files: dict[str, list[int]],
    connections: SshConnections,
) -> Iterator[list[tuple[str, Entry]]]:
    size = path.stat().st_size
    offset, seen_size = files.get(stem, [0, -1])
    if size == seen_size:
        return
    batch: list[tuple[str, Entry]] = []
    replies = _Replies()
    for line in read_raw(path, offset):
        position = f"{stem}:{offset}"
        offset += len(line)
        try:
            record = json.loads(line)
            named = record.get("event_name")
            entry = convert(command, record, connections) if named else None
        except (ValueError, KeyError, TypeError, AttributeError):
            continue  # a line cut short by a crash
        batch += replies.add(position, entry)
        # Not with a request waiting: it would be lost if the siem stopped here.
        if len(batch) >= BATCH and replies.waiting is None:
            yield batch
            files[stem] = [offset, -1]
            batch = []
    yield batch + replies.flush()
    files[stem] = [offset, size]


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
