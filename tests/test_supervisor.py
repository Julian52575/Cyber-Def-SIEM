"""The backend keeps a frontend that answers, whatever happens to it."""

import socket
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from my_siem import backend
from my_siem.backend import Frontend

ANSWERS = """
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.headers["Host"] == "siem.example" else 400)
        self.end_headers()
    def log_message(self, *args): pass
HTTPServer(("127.0.0.1", int(sys.argv[1])), Page).serve_forever()
"""
# The kernel accepts the connection, and nobody ever answers.
HANGS = """
import signal, socket, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
server = socket.create_server(("127.0.0.1", int(sys.argv[1])))
time.sleep(60)
"""


@pytest.fixture
def start(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[str], Frontend]]:
    monkeypatch.setattr(backend, "CHECK_FRONTEND", 0.5)
    monkeypatch.setattr(backend, "RESTART_FRONTEND", 0.1)
    started = []

    def run(script: str) -> Frontend:
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        frontend = Frontend(Path("/"), port, ("siem.example",))
        frontend._command = [sys.executable, "-c", script, str(port)]
        started.append(frontend)
        frontend.watch()
        return frontend

    yield run
    for frontend in started:
        if frontend._process is not None:
            frontend._process.kill()
            frontend._process.wait()


def watch_until(frontend: Frontend, done: Callable[[], bool], limit: float) -> bool:
    end = time.monotonic() + limit
    while time.monotonic() < end:
        began = time.monotonic()
        frontend.watch()
        assert time.monotonic() - began < 0.4  # never waits for an answer
        if done():
            return True
        time.sleep(0.02)
    return False


def pid(frontend: Frontend) -> int | None:
    return frontend._process.pid if frontend._process else None


def test_a_frontend_that_hangs_is_replaced(
    start: Callable[[str], Frontend], caplog: pytest.LogCaptureFixture
) -> None:
    frontend = start(HANGS)
    first = pid(frontend)
    assert watch_until(frontend, lambda: pid(frontend) not in (None, first), 15)
    assert frontend._missed == 0
    assert "does not answer" in caplog.text


def test_a_frontend_that_answers_is_left_alone(
    start: Callable[[str], Frontend],
) -> None:
    frontend = start(ANSWERS)
    first = pid(frontend)
    assert not watch_until(frontend, lambda: pid(frontend) != first, 3)
    assert frontend._missed == 0


def test_one_late_answer_is_forgiven(start: Callable[[str], Frontend]) -> None:
    frontend = start(ANSWERS)
    first = pid(frontend)
    frontend._missed = backend.MAX_MISSED - 1
    assert watch_until(frontend, lambda: frontend._missed == 0, 5)
    assert pid(frontend) == first


def test_requests_come_one_per_line(start: Callable[[str], Frontend]) -> None:
    frontend = start("""
import os, time
os.write(1, b'{"a":1}\\nnoise\\n[1]\\n{"b"')
time.sleep(0.5)
os.write(1, b':2}\\n')
time.sleep(60)
""")
    got: list[object] = []

    def both() -> bool:
        got.extend(frontend.requests())
        return len(got) == 2

    assert watch_until(frontend, both, 10)
    assert got == [{"a": 1}, {"b": 2}]
