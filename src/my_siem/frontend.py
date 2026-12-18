"""The frontend process: serves the webpage, and can only read what the backend writes."""

import importlib
import json
import os
import pwd
import socket
import tempfile
import threading
from collections.abc import Callable
from http.client import HTTPConnection
from typing import Any

import uvicorn
from fastapi import FastAPI

from my_siem.config import LISTEN_ADDRESS, Config, Layout
from my_siem.web.app import create_app

# Otherwise loaded by the first entry shown, which is too late: see warm_up.
importlib.import_module("_strptime")

# Every kind of page and refusal once.
WARM_UP = (
    "/",
    "/overview/alerts?period=7d",
    "/ssh/logs?user=a*&ip=10.0.*&from=2026-01-01T00:00",
    "/ssh/logs?ip=bad&from=bad",
    "/ssh/logs/fragment",
    "/api/ssh/logs",
    "/api/ssh/logs?ip=bad",
    "/status",
    # Refused without its token, once all an import needs is loaded.
    "POST /import",
    "/import/ask?sources=auth_log&count=1&token=none",
    "/import/job",
    "/healthz",
    "/static/style.css",
    "/none",
)


def _server(app: FastAPI) -> uvicorn.Server:
    config = uvicorn.Config(
        app,
        # Not "auto", which looks for optional modules each time it starts.
        loop="asyncio",
        http="h11",
        ws="none",
        log_config=None,
        log_level="warning",
        access_log=False,
        timeout_graceful_shutdown=1,
    )
    return uvicorn.Server(config)


def warm_up(app: FastAPI, host: str) -> None:
    """Serve every kind of page on a private socket, so that all modules are loaded.

    They cannot be once root is given up: their files may be out of reach, such as a
    binary in someone's home folder.
    """
    server = _server(app)
    with (
        tempfile.TemporaryDirectory() as folder,
        socket.socket(socket.AF_UNIX) as sock,
    ):
        address = f"{folder}/socket"
        sock.bind(address)
        sock.listen()
        client = threading.Thread(target=_visit, args=(server, address, host))
        client.start()
        server.run(sockets=[sock])
        client.join()


def _visit(server: uvicorn.Server, address: str, host: str) -> None:
    try:
        for request in WARM_UP:
            method, _, path = request.rpartition(" ")
            connection = HTTPConnection(host, timeout=30)
            connection.sock = socket.socket(socket.AF_UNIX)
            connection.sock.settimeout(30)
            connection.sock.connect(address)
            headers = {"Content-Type": "application/json"}
            connection.request(method or "GET", path, "{}" if method else None, headers)
            connection.getresponse().read()
            connection.close()
    finally:
        server.should_exit = True


def drop_root(account: pwd.struct_passwd) -> None:
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)


def _pipe() -> Callable[[dict[str, Any]], None]:
    """Sends requests to the backend, the only thing the webpage can ask it.

    On what was stdout, which then leads to stderr: nothing printed can pass for one.
    """
    pipe = os.dup(1)
    os.dup2(2, 1)

    def ask(request: dict[str, Any]) -> None:
        # Shorter than PIPE_BUF, so that requests of several threads never mix.
        os.write(pipe, json.dumps(request).encode() + b"\n")

    return ask


def serve(
    layout: Layout, config: Config, account: pwd.struct_passwd | None, child: bool
) -> None:
    """Raises OSError when the port is taken, or the flogs cannot be read."""
    app = create_app(layout, config.allowed_hosts, ask=_pipe() if child else None)
    sock = socket.create_server((LISTEN_ADDRESS, config.port))
    warm_up(app, config.allowed_hosts[0] if config.allowed_hosts else LISTEN_ADDRESS)
    server = _server(app)
    if account is not None:
        drop_root(account)
    for folder in (layout.flogs, layout.state.parent):
        if folder.exists():
            os.listdir(folder)
    if child:
        threading.Thread(target=_stop_with_backend, args=(server,), daemon=True).start()
    server.run(sockets=[sock])


def _stop_with_backend(server: uvicorn.Server) -> None:
    # Until the backend, which holds the other end, is gone. Not through sys.stdin: its
    # lock, held here, would abort the interpreter when it exits on an error.
    gone = False
    while not gone:
        gone = not os.read(0, 1024)
    server.should_exit = True
