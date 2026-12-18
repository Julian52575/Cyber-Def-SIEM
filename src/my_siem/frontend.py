"""The frontend process: serves the webpage, and can only read what the backend writes."""

import asyncio
import os
import pwd
import socket
import sys
import threading
from typing import Any

import uvicorn
from fastapi import FastAPI

from my_siem.config import LISTEN_ADDRESS, Config, Layout
from my_siem.web.app import create_app

# Every kind of page once, so that all modules are loaded before giving up root, after
# which their files may be out of reach.
WARM_UP = ("/", "/ssh/alerts", "/status", "/api/ssh/logs", "/static/style.css", "/none")


async def _warm_up(app: FastAPI) -> None:
    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Any) -> None:
        pass

    for path in WARM_UP:
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "root_path": "",
            "query_string": b"",
            "headers": [(b"host", LISTEN_ADDRESS.encode())],
            "client": (LISTEN_ADDRESS, 0),
            "server": (LISTEN_ADDRESS, 0),
        }
        await app(scope, receive, send)


def drop_root(account: pwd.struct_passwd) -> None:
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)


def serve(
    layout: Layout, config: Config, account: pwd.struct_passwd | None, child: bool
) -> None:
    """Raises OSError when the port is taken, or the flogs cannot be read."""
    app = create_app(layout, config.allowed_hosts)
    server_config = uvicorn.Config(
        app, log_level="warning", access_log=False, timeout_graceful_shutdown=1
    )
    server_config.load()
    sock = socket.create_server((LISTEN_ADDRESS, config.port))
    asyncio.run(_warm_up(app))
    if account is not None:
        drop_root(account)
    for folder in (layout.flogs, layout.state.parent):
        if folder.exists():
            os.listdir(folder)
    server = uvicorn.Server(server_config)
    if child:
        threading.Thread(target=_stop_with_backend, args=(server,), daemon=True).start()
    server.run(sockets=[sock])


def _stop_with_backend(server: uvicorn.Server) -> None:
    sys.stdin.buffer.read()  # until the backend, which holds the other end, is gone
    server.should_exit = True
