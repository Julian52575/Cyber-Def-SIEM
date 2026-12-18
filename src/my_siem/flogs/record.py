"""One flog: a JSON line following the OpenTelemetry log data model."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

type Record = dict[str, Any]

INFO, WARN, ERROR, FATAL = 9, 13, 17, 21
SEVERITY_TEXT = {INFO: "INFO", WARN: "WARN", ERROR: "ERROR", FATAL: "FATAL"}

ALERT = "siem.alert."
# Which line of which source a record comes from: what makes a catch-up exact.
POSITION = "siem.source.position"
# Shared by the entries of one event, in every metric.
EVENT_ID = "siem.event.id"
MIGRATED = "siem.migrated"
SEVERITY = "siem.alert.severity"

# Attributes most entries share.
USER = "user.name"
CLIENT_IP = "client.address"
CLIENT_PORT = "client.port"
PID = "process.pid"
COMMAND_LINE = "process.command_line"
# Whose rights a process has, when USER is who logged in.
PROCESS_USER = "process.user.name"
URL_PATH = "url.path"


def timestamp(at: float) -> str:
    """UTC, always 27 characters, so timestamps sort as text."""
    return datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def at_of(record: Record) -> float:
    return datetime.fromisoformat(record["timestamp"]).timestamp()


def make(
    event_name: str,
    at: float,
    body: str,
    attributes: Mapping[str, Any],
    severity: int = INFO,
) -> Record:
    return {
        "timestamp": timestamp(at),
        "severity_number": severity,
        "severity_text": SEVERITY_TEXT[severity],
        "event_name": event_name,
        "body": body,
        "attributes": {k: v for k, v in attributes.items() if v is not None},
    }


def dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


def fragment(key: str, value: Any, prefix: bool = False) -> bytes:
    """`"key":value` as written in a flog line; with `prefix`, the start of a string.

    Quotes inside a JSON string are escaped, so text chosen by an attacker cannot
    contain a fragment: searching for one in a raw line is exact.
    """
    text = f"{dumps(key)}:{dumps(value)}"
    return (text[:-1] if prefix else text).encode()
