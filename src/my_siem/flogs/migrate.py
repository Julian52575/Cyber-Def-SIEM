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
    EVENT_ID,
    MIGRATED,
    SEVERITY,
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
_LOGINS = {
    f"siem.ssh.{k}"
    for k in ("login_success", "login_failure", "invalid_user", "logout")
}
_CAPTURED = {
    "siem.ssh.connection.opened": ("siem.packet.opened", "ssh"),
    "siem.ssh.connection.closed": ("siem.packet.closed", "ssh"),
    "siem.http.request": ("siem.packet.http_request", "http"),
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
        kind = ALERTS.get(name.removeprefix(ALERT))
        if kind is None:
            return None
        a[SEVERITY] = kind.severity
        new["severity_number"] = otel_severity(kind.severity)
        new["severity_text"] = {13: "WARN", 17: "ERROR", 21: "FATAL"}[
            new["severity_number"]
        ]
        return Entry(kind.metric, _clean(new))
    if name in _LOGINS:
        a[EVENT_ID] = connections.seen(
            a.get("process.pid", 0),
            a.get("user.name", ""),
            a.get("client.address", ""),
            a.get("client.port", 0),
            at_of(old),
        ).event
        return Entry("ssh", _clean(new))
    if command == "http" and IMPORTED in a:
        if name == "siem.http.response":
            new["event_name"] = "siem.http.reply"
        elif name != "siem.http.request":
            return None
        return Entry("http", _clean(new))
    if name not in _CAPTURED:
        return None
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
        and request["attributes"].get("client.address")
        == reply["attributes"].get("client.address")
    )


def migrate(
    root: Path, files: dict[str, list[int]]
) -> Iterator[list[tuple[str, Entry]]]:
    """Batches of (position, entry). `files` maps each file to [offset, size] as read so
    far, and is up to date with the batches already handled when the next one is asked."""
    connections = SshConnections()
    for command, stem, path in prototype_files(root):
        size = path.stat().st_size
        offset, seen_size = files.get(stem, [0, -1])
        if size == seen_size:
            continue
        batch: list[tuple[str, Entry]] = []
        # An imported request waits for its reply, which the prototype logged apart.
        waiting: tuple[str, Entry] | None = None
        for line in read_raw(path, offset):
            position = f"{stem}:{offset}"
            offset += len(line)
            try:
                record = json.loads(line)
                entry = (
                    convert(command, record, connections)
                    if record.get("event_name")
                    else None
                )
            except (ValueError, KeyError, TypeError, AttributeError):
                continue  # a line cut short by a crash
            if waiting is not None:
                request = waiting[1].record
                batch.append(waiting)
                waiting = None
                if entry is not None and _is_reply_to(request, entry.record):
                    key = "http.response.status_code"
                    request["attributes"][key] = entry.record["attributes"].get(key)
                    continue
            if entry is None:
                continue
            if entry.record["event_name"] == "siem.http.request":
                waiting = (position, entry)
                continue
            batch.append((position, entry))
            if len(batch) >= BATCH:
                yield batch
                files[stem] = [offset, -1]
                batch = []
        if waiting is not None:
            batch.append(waiting)
        yield batch
        files[stem] = [offset, size]


def _content(r: Record) -> tuple[Any, ...]:
    """What tells one log line from another, however the record was made."""
    a, name = r["attributes"], r["event_name"]
    keys: tuple[str, ...]
    if name == "siem.http.request":
        keys = ("client.address", "http.request.method", "url.path", "url.query")
    else:
        keys = ("user.name", "client.address", "client.port")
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
                    key = (r["event_name"], r["attributes"].get("client.address"))
                    alerts[key].append(at_of(r))
                else:
                    entries[_content(r)] += 1
        self._entries[(metric, hour)] = entries
        self._alerts[(metric, hour)] = alerts

    def claim(self, metric: str, r: Record, window: float = 60.0) -> bool:
        """True if `r` is already recorded. An alert is, within `window` seconds of one
        of the same name and address: counting may have started at another entry."""
        at = at_of(r)
        hour = hour_start(at)
        if r["event_name"].startswith(ALERT):
            key = (r["event_name"], r["attributes"].get("client.address"))
            for h in (hour, hour - HOUR, hour + HOUR):
                self._load(metric, h)
                times = self._alerts[(metric, h)].get(key, [])
                near = [t for t in times if abs(t - at) <= window]
                if near:
                    times.remove(min(near, key=lambda t: abs(t - at)))
                    return True
            return False
        self._load(metric, hour)
        entries, content = self._entries[(metric, hour)], _content(r)
        if entries[content] <= 0:
            return False
        entries[content] -= 1
        return True
