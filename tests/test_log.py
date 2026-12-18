"""What the processes print, and that the frontend needs no file once it gave up root."""

import json
import os
import signal
import socket
import subprocess
import sys
import time
from http.client import HTTPConnection
from pathlib import Path

import pytest
from conftest import NOW, Siem, access, syslog

from my_siem.config import Layout


def run(code: str, *args: str) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-c", code, *args]
    return subprocess.run(
        command, capture_output=True, text=True, timeout=60, check=False
    )


def test_every_line_has_its_level() -> None:
    done = run("""
import logging, threading, warnings
from my_siem import log
log.setup(); log.adopt_scapy()
logging.getLogger("my_siem").info("one\\ntwo")
logging.getLogger("my_siem.x").warning("w")
logging.getLogger("uvicorn.error").critical("c")
logging.getLogger("other").info("hidden")
logging.getLogger("scapy.runtime").warning("s")
warnings.warn("deprecated")
threading.Thread(target=lambda: 1 / 0).start()
raise ValueError("boom")
""")
    lines = done.stderr.splitlines()
    assert lines[:5] == [
        "[INFO] one",
        "[INFO] two",
        "[WARN] w",
        "[ERROR] c",
        "[WARN] s",
    ]
    assert all(x.startswith(("[INFO] ", "[WARN] ", "[ERROR] ")) for x in lines)
    assert "[ERROR] ValueError: boom" in lines
    assert "[ERROR] ZeroDivisionError: division by zero" in lines
    assert "hidden" not in done.stderr
    assert done.returncode == 1


def configured(root: Path, port: int, **settings: str) -> Path:
    path = Layout(root).config
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"port": port, "packet": {"enabled": False}, **settings})
    )
    return root


def test_a_taken_port_is_one_clear_error(tmp_path: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as taken:
        root = configured(tmp_path, taken.getsockname()[1])
        command = [sys.executable, "-m", "my_siem.main", "frontend", "--child"]
        # Its input stays open, as the backend's end does.
        with subprocess.Popen(
            [*command, "--path", str(root)],
            stdin=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as p:
            assert p.stderr is not None
            [line] = p.stderr.read().splitlines()
            assert p.wait(10) == 1
    assert line.startswith("[ERROR] cannot serve the webpage: ")


@pytest.mark.skipif(os.geteuid() == 0, reason="would switch to the service user")
def test_the_frontend_stops_with_its_backend(tmp_path: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    command = [sys.executable, "-m", "my_siem.main", "frontend", "--child"]
    with subprocess.Popen(
        [*command, "--path", str(configured(tmp_path, port))],
        stdin=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as p:
        _, printed = p.communicate(timeout=30)  # closes its input
        assert (p.returncode, printed) == (0, "")


def test_nothing_is_loaded_after_the_warm_up(siem: Siem, tmp_path: Path) -> None:
    siem.append(
        "auth.log", syslog(NOW, "sshd[1]", "Invalid user x from 10.0.0.5 port 1")
    )
    siem.append("access.log", access(NOW - 7200, "/.env"), access(NOW))
    siem.start()
    siem.stop()
    # Warmed up on an empty siem, then every page of one that has entries.
    done = run(
        """
import sys
from pathlib import Path
from my_siem import frontend
from my_siem.config import Layout
from my_siem.metrics import METRICS
from my_siem.web.app import create_app
empty, full, now = Layout(Path(sys.argv[1])), Layout(Path(sys.argv[2])), float(sys.argv[3])
app = create_app(full, ["localhost"], lambda: now)
frontend.warm_up(create_app(empty, ["localhost"]), "localhost")
class Late:
    def find_spec(self, name, path=None, target=None):
        print("loaded late:", name)
sys.meta_path.insert(0, Late())
frontend.WARM_UP = [
    f"{start}/{m}/{v}{end}"
    for m in ("overview", *METRICS) for v in ("logs", "alerts")
    for start, end in (("", ""), ("/api", ""), ("", "?period=100d&ip=10.*&page=2"))
] + ["/", "/status", "/static/live.js", "/none"]
frontend.warm_up(app, "localhost")
frontend.warm_up(app, "evil.example")
print("done")
""",
        str(tmp_path / "empty"),
        str(siem.layout.root),
        str(NOW + 60),
    )
    assert (done.stdout, done.stderr) == ("done\n", "")


def test_an_exposed_webpage_is_warned_about_and_reachable(tmp_path: Path) -> None:
    with socket.create_server(("0.0.0.0", 0)) as free:
        port = free.getsockname()[1]
    root = configured(tmp_path, port, host="0.0.0.0")
    command = [sys.executable, "-m", "my_siem.main", "--path", str(root)]
    with subprocess.Popen(command, stderr=subprocess.PIPE, text=True) as p:
        assert p.stderr is not None
        lines = [p.stderr.readline(), p.stderr.readline()]
        status, end = 0, time.monotonic() + 30
        while not status and time.monotonic() < end:
            # Not 127.0.0.1, which the default address answers to as well.
            connection = HTTPConnection("127.0.0.2", port, timeout=5)
            try:
                connection.request("GET", "/healthz", headers={"Host": "localhost"})
                status = connection.getresponse().status
            except OSError:
                time.sleep(0.1)
            finally:
                connection.close()
        p.send_signal(signal.SIGTERM)
        assert p.wait(30) == 0
    assert lines[0] == f"[INFO] watching, webpage on http://0.0.0.0:{port}/\n"
    assert lines[1].startswith("[WARN] the webpage has no login")
    assert status == 200


def test_the_backend_says_what_it_does(tmp_path: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    command = [sys.executable, "-m", "my_siem.main", "--path"]
    with subprocess.Popen(
        [*command, str(configured(tmp_path, port))], stderr=subprocess.PIPE, text=True
    ) as p:
        assert p.stderr is not None
        line = p.stderr.readline()
        p.send_signal(signal.SIGTERM)
        assert p.wait(30) == 0
    assert line == f"[INFO] watching, webpage on http://127.0.0.1:{port}/\n"
