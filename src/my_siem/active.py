"""What is open or running right now: a current state, written beside the flogs."""

import json
from collections.abc import Iterable
from pathlib import Path

from my_siem.flogs.files import list_flogs, read_raw
from my_siem.flogs.record import PID, POSITION, Record, at_of
from my_siem.sources.proc import Processes

MAX_SESSIONS = 10_000
# A syslog line may only have whole seconds, and the boot time always does.
TOLERANCE = 2.0

_OPENED = {"siem.ssh.login_success": "ssh", "siem.user.login": "user"}
_CLOSED = {"siem.ssh.logout": "ssh", "siem.user.logout": "user"}


class Sessions:
    """The logins without a logout yet, by metric and PID."""

    def __init__(self, records: Iterable[Record] = ()) -> None:
        self._open: dict[tuple[str, int], Record] = {}
        for r in records:
            self.feed(r)

    def feed(self, r: Record) -> None:
        """Entries may come twice, or late: only the newest of a PID counts."""
        name = r["event_name"]
        metric = _OPENED.get(name) or _CLOSED.get(name)
        pid = r["attributes"].get(PID)
        if metric is None or not pid:
            return
        key = (metric, pid)
        known = self._open.get(key)
        if known is not None and known["timestamp"] > r["timestamp"]:
            return
        self._open.pop(key, None)
        if name in _OPENED:
            self._open[key] = r
            if len(self._open) > MAX_SESSIONS:
                del self._open[next(iter(self._open))]

    def replay(self, flogs: Path, since: float) -> None:
        """Find the sessions opened before they were followed."""
        wanted = [f'"event_name":"{n}"'.encode() for n in (*_OPENED, *_CLOSED)]
        for metric in ("ssh", "user"):
            for f in list_flogs(flogs, metric, since):
                for line in read_raw(f.path):
                    if any(w in line for w in wanted):
                        try:
                            self.feed(json.loads(line))
                        except ValueError:
                            continue  # cut short by a crash

    def confirm(self, processes: Processes, boot: float) -> None:
        """Forget those whose process ended: a crash or a reboot logs no logout."""
        ended = []
        for key, r in self._open.items():
            started = processes.started(key[1], boot)
            if started is None or started > at_of(r) + TOLERANCE:
                ended.append(key)
        for key in ended:
            del self._open[key]

    def of(self, metric: str) -> list[Record]:
        return [
            {
                **r,
                "attributes": {
                    k: v for k, v in r["attributes"].items() if k != POSITION
                },
            }
            for (m, _), r in self._open.items()
            if m == metric
        ]

    def to_json(self) -> list[Record]:
        return list(self._open.values())
