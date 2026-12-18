"""What each section's table shows of a record."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from my_siem.alerts import ALERTS, meaning
from my_siem.flogs.record import ALERT, EVENT_ID, SEVERITY, Record
from my_siem.metrics import METRICS
from my_siem.web.filters import OVERVIEW
from my_siem.web.format import fmt_at, fmt_bytes, fmt_duration

type Attributes = dict[str, Any]

# Seconds since the start of what is active, when the list was made.
DURATION = "siem.active.duration"


@dataclass(frozen=True)
class Column:
    title: str
    text: Callable[[Attributes], Any]
    # Long and attacker-chosen: wraps rather than widen the table.
    wrap: bool = False


def _attr(name: str) -> Callable[[Attributes], Any]:
    return lambda a: a.get(name)


def _address(a: Attributes, side: str = "client") -> str | None:
    ip, port = a.get(f"{side}.address"), a.get(f"{side}.port")
    if not ip:
        return None
    return f"{f'[{ip}]' if ':' in ip and port else ip}{f':{port}' if port else ''}"


def _target(a: Attributes) -> str | None:
    query = a.get("url.query")
    path = a.get("url.path")
    return f"{path}?{query}" if query else path


def _size(a: Attributes) -> str | None:
    size = a.get("http.response.body.size")
    return None if size is None else fmt_bytes(size)


def _rules(a: Attributes) -> str:
    return ", ".join(a.get("siem.http.rules") or [])


def _user_detail(a: Attributes) -> str | None:
    if command := a.get("process.command_line"):
        failed = a.get("siem.sudo.failure_text")
        return f"{command} ({failed})" if failed else str(command)
    if a.get("siem.account.change"):
        group, by = a.get("siem.account.group"), a.get("siem.account.by")
        text = f"added to group {group}" if group else "account created"
        return f"{text} by {by}" if by else text
    service = a.get("siem.user.service")
    return f"through {service}" if service else None


def _ran_as(a: Attributes) -> Any:
    return a.get("siem.sudo.target_user") or a.get("process.user.name")


def _packet_detail(a: Attributes) -> str | None:
    if a.get("http.request.method"):
        return f"{a['http.request.method']} {_target(a)} ({a.get('http.request.header.host') or 'no host'})"
    if a.get("http.response.status_code"):
        return f"status {a['http.response.status_code']}"
    if version := a.get("tls.protocol.version"):
        alpn = ", ".join(a.get("tls.client.supported_alpn") or [])
        name = a.get("tls.server_name") or "no server name"
        proto = str(a.get("tls.protocol.name", "tls")).upper()
        return f"{name}, {proto} {version}" + (f", {alpn}" if alpn else "")
    if "siem.packet.duration" in a:
        return (
            f"{fmt_duration(a['siem.packet.duration'])}, "
            f"{a.get('siem.packet.packets', 0)} packets, "
            f"{fmt_bytes(a.get('siem.packet.bytes', 0))}"
        )
    return "plaintext HTTP" if a.get("siem.packet.plaintext_http") else None


def _sender(a: Attributes) -> str | None:
    if "siem.process.signal" not in a:
        return None
    name, pid = a.get("siem.process.sender.name"), a.get("siem.process.sender.pid")
    return f"signal {a['siem.process.signal']} from {name} ({pid})"


_USER = Column("User", _attr("user.name"))
_FROM = Column("IP address", _address)
_HTTP = (
    _FROM,
    Column("Method", _attr("http.request.method")),
    Column("Host", _attr("http.request.header.host"), wrap=True),
    Column("Target", _target, wrap=True),
    Column("Status", _attr("http.response.status_code")),
    Column("Size", _size),
    Column("User agent", _attr("user_agent.original"), wrap=True),
    Column("Referer", _attr("http.request.header.referer"), wrap=True),
    Column("Attack pattern", _rules, wrap=True),
)

COLUMNS: dict[str, tuple[Column, ...]] = {
    "user": (
        _USER,
        Column("Run as", _ran_as),
        _FROM,
        Column("Details", _user_detail, wrap=True),
    ),
    "ssh": (
        _USER,
        _FROM,
        Column("Method", _attr("siem.ssh.auth.method")),
        Column("sshd PID", _attr("process.pid")),
    ),
    "http": _HTTP,
    "https": _HTTP,
    "processes": (
        Column("Login user", _attr("user.name")),
        Column("Run as", _attr("process.user.name")),
        Column("PID", _attr("process.pid")),
        Column("Parent PID", _attr("process.parent_pid")),
        Column(
            "Program",
            lambda a: (
                a.get("process.executable.path") or a.get("process.executable.name")
            ),
            wrap=True,
        ),
        Column("Command", _attr("process.command_line"), wrap=True),
        Column("Killed by", _sender),
    ),
    "packet": (
        Column("Protocol", _attr("network.protocol.name")),
        Column("Client", _address),
        Column("Server", lambda a: _address(a, "server")),
        Column("Details", _packet_detail, wrap=True),
    ),
}


_PID = Column("PID", _attr("process.pid"))
_LASTS = Column("Duration", lambda a: fmt_duration(a[DURATION]))

ACTIVE_COLUMNS: dict[str, tuple[Column, ...]] = {
    "user": (_USER, Column("Service", _attr("siem.user.service")), _FROM, _PID, _LASTS),
    "ssh": (
        _USER,
        Column("Client", _address),
        Column("Method", _attr("siem.ssh.auth.method")),
        Column("sshd PID", _attr("process.pid")),
        _LASTS,
    ),
    "processes": (
        Column("Login user", _attr("user.name")),
        Column("Run as", _attr("process.user.name")),
        _PID,
        Column("Parent PID", _attr("process.parent_pid")),
        Column("Command", _attr("process.command_line"), wrap=True),
        _LASTS,
    ),
    "packet": (
        Column("Protocol", _attr("network.protocol.name")),
        Column("Client", _address),
        Column("Server", lambda a: _address(a, "server")),
        _LASTS,
        Column("Last packet", lambda a: fmt_at(a["siem.packet.last"])),
        Column("Packets", _attr("siem.packet.packets")),
        Column("Size", lambda a: fmt_bytes(a["siem.packet.bytes"])),
    ),
}


def active_columns(section: str) -> list[str]:
    """The titles after the start, and before "Linked entries"."""
    if section == OVERVIEW:
        return ["Section", "User", "IP address", "Duration", "Details"]
    return [c.title for c in ACTIVE_COLUMNS[section]]


def active_row(section: str, metric: str, r: Record) -> dict[str, Any]:
    a = r["attributes"]
    if section == OVERVIEW:
        cells = [
            _cell(METRICS[metric].title),
            _cell(a.get("user.name") or a.get("process.user.name")),
            _cell(a.get("client.address")),
            _cell(_LASTS.text(a)),
            _cell(r["body"], wrap=True),
        ]
    else:
        cells = [_cell(c.text(a), c.wrap) for c in ACTIVE_COLUMNS[section]]
    return {
        "at": r["timestamp"],
        "time": fmt_at(r["timestamp"]),
        "event": a.get(EVENT_ID),
        "alert": None,
        "cells": cells,
    }


def columns(section: str, alerts: bool) -> list[str]:
    """The titles after the time, and before "Linked entries"."""
    if alerts:
        own = ["Severity", "Alert", "User", "IP address", "Message"]
        return ["Section", *own] if section == OVERVIEW else own
    if section == OVERVIEW:
        return ["Section", "Activity", "User", "IP address", "Details"]
    return ["Activity", *(c.title for c in COLUMNS[section])]


def _cell(text: Any, wrap: bool = False) -> dict[str, Any]:
    shown = "–" if text is None or text == "" else str(text)
    return {"text": shown, "wrap": wrap}


def row(section: str, alerts: bool, metric: str, r: Record) -> dict[str, Any]:
    a = r.get("attributes") or {}
    name = r["event_name"]
    where = [_cell(METRICS[metric].title)] if section == OVERVIEW else []
    who = [_cell(a.get("user.name")), _cell(a.get("client.address"))]
    shown: dict[str, Any] = {
        "at": r["timestamp"],
        "time": fmt_at(r["timestamp"]),
        "event": a.get(EVENT_ID),
        "alert": None,
    }
    if alerts:
        alert = name.removeprefix(ALERT)
        severity = a.get(SEVERITY) or ALERTS[alert].severity
        shown["alert"] = alert
        shown["severity"] = severity
        shown["meaning"] = meaning(severity)
        shown["before"] = where
        shown["cells"] = [*who, _cell(r["body"], wrap=True)]
        return shown
    activity = _cell(METRICS[metric].activities.get(name, name))
    if section == OVERVIEW:
        shown["cells"] = [*where, activity, *who, _cell(r["body"], wrap=True)]
    else:
        values = [_cell(c.text(a), c.wrap) for c in COLUMNS[section]]
        shown["cells"] = [activity, *values]
    return shown
