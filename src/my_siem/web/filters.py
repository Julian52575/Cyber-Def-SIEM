"""The filters of a page, read from its URL."""

import ipaddress
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlencode

from my_siem.alerts import ALERTS
from my_siem.clock import TZ, local
from my_siem.flogs.record import (
    ALERT,
    CLIENT_IP,
    EVENT_ID,
    PROCESS_USER,
    USER,
    fragment,
)
from my_siem.flogs.search import Query
from my_siem.flogs.window import Window
from my_siem.metrics import METRICS

PERIODS = {
    "15m": ("Last 15 minutes", Window("minute", 15)),
    "1h": ("Last hour", Window("minute", 60)),
    "6h": ("Last 6 hours", Window("hour", 6)),
    "24h": ("Last 24 hours", Window("hour", 24)),
    "7d": ("Last 7 days", Window("day", 7)),
    "30d": ("Last 30 days", Window("day", 30)),
    "100d": ("Last 100 days", Window("day", 100)),
}
DEFAULT_PERIOD = "24h"
FIELDS = (
    "period",
    "from",
    "to",
    "metric",
    "user",
    "ip",
    "activity",
    "alert",
    "severity",
    "event",
    "page",
)
MAX_PAGE = 1000
OVERVIEW = "overview"
VIEWS = ("logs", "active", "alerts")


def _when(text: str) -> float:
    """A datetime-local field, in Paris time."""
    at = datetime.fromisoformat(text)
    return (at if at.tzinfo else at.replace(tzinfo=TZ)).timestamp()


@dataclass
class Filters:
    """What the form shows, as typed, and what was wrong with it."""

    section: str  # a metric, or the overview
    view: str  # one of VIEWS
    values: dict[str, str]
    errors: dict[str, str] = field(default_factory=dict)
    now: float = field(default_factory=time.time)

    @classmethod
    def read(
        cls, section: str, view: str, params: Mapping[str, str], now: float
    ) -> "Filters":
        values = {k: params.get(k, "").strip()[:256] for k in FIELDS}
        f = cls(section, view, values, now=now)
        if values["period"] not in PERIODS:
            # What is open for long is still active: no limit unless asked.
            values["period"] = "" if f.active else DEFAULT_PERIOD
        f._check()
        return f

    @property
    def alerts(self) -> bool:
        return self.view == "alerts"

    @property
    def active(self) -> bool:
        return self.view == "active"

    def _check_times(self) -> None:
        v = self.values
        times = {}
        for name in ("from", "to"):
            if v[name]:
                try:
                    times[name] = _when(v[name])
                except (ValueError, OverflowError):
                    self.errors[name] = (
                        "Enter a date and time, such as 2026-12-18 14:30."
                    )
        if len(times) == 2 and times["from"] >= times["to"]:
            self.errors["to"] = "The end must be after the start."

    def _check(self) -> None:
        self._check_times()
        v = self.values
        if v["ip"] and not v["ip"].endswith("*"):
            try:
                v["ip"] = str(ipaddress.ip_address(v["ip"]))
            except ValueError:
                self.errors["ip"] = (
                    "Enter an IP address such as 10.0.0.5, or its start such as 10.0.*"
                )
        metric = METRICS.get(v["metric"])
        if metric is None or (self.active and not metric.has_active):
            v["metric"] = ""
        if v["severity"] not in {str(n) for n in range(1, 11)}:
            v["severity"] = ""
        if not (v["page"].isdecimal() and 1 <= int(v["page"]) <= MAX_PAGE):
            v["page"] = "1"

    @property
    def page(self) -> int:
        return int(self.values["page"])

    @property
    def window(self) -> Window | None:
        """The period, unless exact times replace it."""
        if self.values["from"] or self.values["to"] or not self.values["period"]:
            return None
        return PERIODS[self.values["period"]][1]

    @property
    def narrowed(self) -> bool:
        """Whether anything but time is filtered: the counts then say nothing."""
        names = ("user", "ip", "activity", "alert", "severity", "event", "metric")
        return any(self.values[n] for n in names)

    def describe(self) -> str:
        if self.window is not None:
            return PERIODS[self.values["period"]][0]
        ends = [
            f"{word} {self.values[name].replace('T', ' ')}"
            for word, name in (("from", "from"), ("to", "to"))
            if self.values[name]
        ]
        return " ".join(ends).capitalize() or "Any time"

    def metrics(self, available: list[str]) -> list[str]:
        if self.section != OVERVIEW:
            return [m for m in available if m == self.section]
        return [m for m in available if self.values["metric"] in ("", m)]

    def _names(self) -> tuple[bytes, ...]:
        v = self.values
        if not self.alerts:
            names = [
                name
                for metric in METRICS.values()
                for name in metric.activities
                if v["activity"] in ("", name)
            ]
            return tuple(fragment("event_name", n) for n in names)
        least = int(v["severity"] or 1)
        kinds = [
            a.name
            for a in ALERTS.values()
            if a.severity >= least and v["alert"] in ("", a.name)
        ]
        return tuple(fragment("event_name", ALERT + n) for n in kinds)

    def query(self) -> Query:
        v = self.values
        # Everything active is of one kind per metric.
        groups = [] if self.active else [self._names()]
        for value, keys in (
            (v["user"], (USER, PROCESS_USER)),
            (v["ip"], (CLIENT_IP, "server.address")),
            (v["event"], (EVENT_ID,)),
        ):
            if value:
                prefix = value.endswith("*")
                groups.append(
                    tuple(fragment(k, value.rstrip("*"), prefix) for k in keys)
                )
        if self.window is not None:
            since, until = float(self.window.since(self.now)), self.now + 86400
        else:
            since = _when(v["from"]) if v["from"] else 0.0
            # The minute named is included.
            until = _when(v["to"]) + 60 if v["to"] else self.now + 86400
        return Query(since, until, tuple(groups))

    def tab(self, view: str) -> str:
        """The query string that leads to another view with the filters they share."""
        changes = dict.fromkeys(("page", "activity", "alert", "severity"), "")
        if view != self.view and "active" in (view, self.view):
            # Time filters the entries there, and the start here.
            changes |= dict.fromkeys(("period", "from", "to"), "")
        return self.url(**changes)

    def url(self, **changes: str) -> str:
        """The query string of these filters, without those left empty."""
        values = {**self.values, **changes}
        if values["page"] == "1":
            values["page"] = ""
        return urlencode({k: x for k, x in values.items() if x})


def local_input(at: float) -> str:
    """For a datetime-local field."""
    return local(at).strftime("%Y-%m-%dT%H:%M")
