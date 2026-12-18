"""A siem in a temporary folder, reading made-up system logs at a made-up time."""

import json
import os
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from my_siem.backend import Backend
from my_siem.config import Config, Layout, PacketConfig, SourcesConfig
from my_siem.flogs.files import list_flogs, read_raw
from my_siem.metrics import METRICS
from my_siem.sources.audit import AuditdWatch

# 2026-12-18 12:00:00 in Paris
NOW = 1_797_591_600.0
BOOT = NOW - 10 * 86400


class Clock:
    def __init__(self, now: float = NOW) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def stamp(at: float) -> str:
    return datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def syslog(at: float, tag: str, text: str) -> str:
    return f"{stamp(at)} bastion {tag}: {text}\n"


def access(
    at: float,
    target: str = "/",
    status: int = 200,
    ip: str = "203.0.113.9",
    agent: str = "curl/8.5",
    tail: str = ' "example.org" "http"',
) -> str:
    when = datetime.fromtimestamp(at, UTC).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (
        f'{ip} - - [{when}] "GET {target} HTTP/1.1" {status} 153 "-" "{agent}"{tail}\n'
    )


class Proc:
    """A made-up /proc."""

    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir()
        (root / "stat").write_text(f"cpu 1 2 3\nbtime {int(BOOT)}\n")

    def run(
        self,
        pid: int,
        started: float,
        command: str = "sshd: bob [priv]",
        name: str = "sshd",
        state: str = "S",
        flags: int = 0,
        login: str = "4294967295",
    ) -> None:
        folder = self.root / str(pid)
        folder.mkdir(exist_ok=True)
        ticks = round((started - BOOT) * os.sysconf("SC_CLK_TCK"))
        between = " ".join(["0"] * 12)
        (folder / "stat").write_text(
            f"{pid} ({name}) {state} 1 1 1 0 -1 {flags} {between} {ticks} 0 0\n"
        )
        (folder / "status").write_text("Name:\tx\nUid:\t0\t0\t0\t0\n")
        (folder / "cmdline").write_bytes(command.replace(" ", "\0").encode() + b"\0")
        (folder / "loginuid").write_text(login)

    def end(self, pid: int) -> None:
        shutil.rmtree(self.root / str(pid))


class Siem:
    """Runs a backend until it caught up, as many times as a test restarts it."""

    def __init__(self, root: Path, clock: Clock) -> None:
        self.root = root
        self.clock = clock
        self.layout = Layout(root / "siem")
        self.var = root / "var"
        self.var.mkdir()
        self.proc = Proc(root / "proc")
        self.config = Config(
            sources=SourcesConfig(
                auth_log=str(self.var / "auth.log"),
                kern_log=str(self.var / "kern.log"),
                access_log=str(self.var / "access.log"),
                audit_log=str(self.var / "audit.log"),
            ),
            packet=PacketConfig(enabled=False),
        )
        self.backend: Backend | None = None

    def append(self, name: str, *lines: str) -> None:
        with (self.var / name).open("a") as f:
            f.write("".join(lines))

    def start(self) -> Backend:
        self.backend = Backend(
            self.layout, self.config, clock=self.clock, proc=self.proc.root
        )
        self.turn()
        return self.backend

    def turn(self) -> None:
        assert self.backend is not None
        while self.backend.step():
            pass

    def stop(self) -> None:
        if self.backend is not None:
            self.backend.close()
            self.backend = None

    def crash(self) -> None:
        """End without saving anything more."""
        assert self.backend is not None
        self.backend._lock.close()
        self.backend = None

    def ask(self, **request: Any) -> dict[str, Any]:
        """Ask for an import as the webpage does, and wait for its end."""
        assert self.backend is not None
        self._asked = getattr(self, "_asked", 0) + 1
        self.backend.importer.ask({"id": f"{self._asked:016x}", **request})
        self.turn()
        return self.backend.importer.job

    def estimate(
        self, *sources: str, unit: str = "day", count: int = 10
    ) -> dict[str, Any]:
        return self.ask(
            action="estimate", sources=list(sources), unit=unit, count=count
        )

    def import_all(self, *sources: str) -> dict[str, Any]:
        job = self.estimate(*(sources or ("auth_log", "access_log")))
        return self.ask(action="import", estimate=job["id"])

    def restart(self) -> None:
        self.stop()
        self.start()

    def flogs(self, metric: str, name: str = "") -> list[dict[str, Any]]:
        return [
            r
            for f in list_flogs(self.layout.flogs, metric)
            for r in map(json.loads, read_raw(f.path))
            if name in r["event_name"]
        ]

    def active(self, metric: str) -> list[dict[str, Any]]:
        """What is listed as active after a few more seconds."""
        self.clock.now += 4
        self.turn()
        data = json.loads(self.layout.active.read_text())
        return list(data[metric]["entries"])

    def names(self) -> list[str]:
        return [r["event_name"] for m in METRICS for r in self.flogs(m)]

    def alerts(self) -> list[str]:
        return [n.removeprefix("siem.alert.") for n in self.names() if ".alert." in n]


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def siem(
    tmp_path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Siem]:
    # Whatever runs on the machine testing it.
    monkeypatch.setattr(AuditdWatch, "running", lambda _: True)
    s = Siem(tmp_path, clock)
    yield s
    s.stop()
