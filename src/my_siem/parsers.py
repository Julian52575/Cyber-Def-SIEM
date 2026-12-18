"""One parser per system log, with what they remember from one line to the next."""

from collections.abc import Callable
from typing import Any

from my_siem.config import Config
from my_siem.entry import Entry
from my_siem.flogs.record import Record, at_of
from my_siem.sources.access_log import AccessParser
from my_siem.sources.audit import AuditParser
from my_siem.sources.auth import AuthParser, SshConnections
from my_siem.sources.journal import Entry as JournalEntry
from my_siem.sources.kern import parse_kernel
from my_siem.sources.syslog import Message, parse_line
from my_siem.sources.tail import Line

type Parsed = list[tuple[str, Entry]]


class Parsers:
    def __init__(
        self,
        config: Config,
        clock: Callable[[], float],
        find_login: Callable[[int, str, float], Record | None],
    ) -> None:
        self._clock = clock
        self.connections = SshConnections(find_login)
        self.access = AccessParser()
        self.audit = AuditParser()
        self._auth = AuthParser(config.user_activity.login_services, self.connections)
        self.of: dict[str, Callable[[Any], Parsed]] = {
            # First: audit.log entries are compared to the sudo commands of auth.log.
            "auth_log": self._parse_auth,
            "access_log": self._parse_access,
            "audit_log": lambda x: self.audit.parse(x.text, x.position),
            "kern_log": self._parse_kern,
        }

    def _message(self, x: Line | JournalEntry) -> Message | None:
        if isinstance(x, JournalEntry):
            return x.message
        return parse_line(x.text, self._clock())

    def _parse_auth(self, x: Line | JournalEntry) -> Parsed:
        message = self._message(x)
        entries = self._auth.parse(message) if message else []
        for _, r in entries:
            if r["event_name"] == "siem.user.command":
                a = r["attributes"]
                self.audit.sudo_command(
                    a["user.name"], a["process.command_line"], at_of(r)
                )
        return [(x.position, e) for e in entries]

    def _parse_access(self, x: Line) -> Parsed:
        return [(x.position, e) for e in self.access.parse(x.text)]

    def _parse_kern(self, x: Line | JournalEntry) -> Parsed:
        message = self._message(x)
        return [(x.position, e) for e in parse_kernel(message)] if message else []
