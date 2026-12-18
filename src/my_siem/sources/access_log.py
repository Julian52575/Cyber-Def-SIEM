"""The web server's access log: http and https requests, with their replies.

nginx's `siem` format is its default "combined" one, then the requested host and the scheme:

    203.0.113.9 - - [27/Nov/2026:15:04:05 +0100] "GET /x HTTP/1.1" 404 153 "-" "curl/8.5" "example.org" "http"

Without these two, http and https cannot be told apart: everything is filed under http.
"""

import re
from datetime import datetime
from pathlib import Path

from my_siem.config import AUTO
from my_siem.entry import Entry
from my_siem.flogs.record import (
    CLIENT_IP,
    INFO,
    URL_PATH,
    USER,
    WARN,
    make,
)
from my_siem.wire.http import MAX_FIELD, HttpRequest, match_rules, parse_request

# Debian's nginx and Apache, then Red Hat's Apache.
ACCESS_LOGS = (
    Path("/var/log/nginx/access.log"),
    Path("/var/log/apache2/access.log"),
    Path("/var/log/httpd/access_log"),
)

# Apache escapes a quote as \", nginx as \x22.
_QUOTED = r'"((?:[^"\\]|\\.)*)"'
_LINE = re.compile(
    rf"^(?P<ip>\S+) \S+ (?P<user>.*?) \[(?P<at>[^\]]+)\] {_QUOTED} "
    rf"(?P<status>\d{{3}}) (?P<size>\d+|-)"
    rf"(?: {_QUOTED} {_QUOTED})?(?: {_QUOTED} {_QUOTED})?"
)


def resolve_access_log(setting: str) -> Path:
    if setting != AUTO:
        return Path(setting)
    return next((p for p in ACCESS_LOGS if p.exists()), ACCESS_LOGS[0])


def _given(value: str | None) -> str | None:
    return value[:MAX_FIELD] if value and value != "-" else None


class AccessParser:
    def __init__(self) -> None:
        # Whether the last line told the scheme; None before any line.
        self.has_scheme: bool | None = None

    def parse(self, line: str) -> list[Entry]:
        m = _LINE.match(line)
        if m is None:
            return []
        try:
            at = datetime.strptime(m["at"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            return []
        # By position: ip, user, at, request, status, size, then the optional ones.
        request_line, referer, agent, host, scheme = (m[i] for i in (4, 7, 8, 9, 10))
        self.has_scheme = scheme in {"http", "https"}
        metric = "https" if scheme == "https" else "http"
        status, ip = int(m["status"]), m["ip"]
        parsed = parse_request(f"{request_line}\r\n".encode("utf-8", "replace"))
        # Junk, such as a TLS handshake sent to the plain port, is an entry too.
        req = HttpRequest(
            method=parsed.method if parsed else "",
            target=parsed.target if parsed else request_line[:MAX_FIELD],
            version=parsed.version if parsed else "",
            host=_given(host),
            user_agent=_given(agent),
        )
        rules = match_rules(req)
        what = f"{req.method} {req.target}" if parsed else "malformed request"
        attributes = {
            CLIENT_IP: ip,
            USER: _given(m["user"]),
            "http.request.method": req.method or None,
            URL_PATH: req.path,
            "url.query": req.target.partition("?")[2] or None,
            "url.scheme": scheme if self.has_scheme else None,
            "http.request.header.host": req.host,
            "http.request.header.referer": _given(referer),
            "user_agent.original": req.user_agent,
            "network.protocol.version": req.version or None,
            "http.response.status_code": status,
            "http.response.body.size": int(m["size"]) if m["size"] != "-" else None,
            "siem.http.rules": rules or None,
        }
        severity = WARN if rules or status >= 400 else INFO
        body = f"{what} from {ip}: {status}"
        return [
            Entry(
                metric, make(f"siem.{metric}.request", at, body, attributes, severity)
            )
        ]
