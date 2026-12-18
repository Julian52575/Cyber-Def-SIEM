"""auth.log: ssh logins, user sessions, sudo commands and account changes."""

import re
from collections.abc import Callable
from dataclasses import dataclass

from my_siem.entry import Entry
from my_siem.flogs.record import EVENT_ID, INFO, WARN, Record, make
from my_siem.sources.syslog import Message

# OpenSSH >= 9.8 logs from "sshd-session" instead of "sshd".
SSHD = frozenset({"sshd", "sshd-session"})

# Greedy user names, anchored at the end: the address is always the last "from", so a
# user name such as "x from 8.8.8.8 port 1" cannot forge one.
_FROM = r"(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)"
_LOGIN = re.compile(rf"^Accepted (?P<method>\S+) for {_FROM}(?: ssh2(?:: .*)?)?$")
_FAILED = re.compile(
    rf"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?{_FROM}(?: ssh2(?:: .*)?)?$"
)
_INVALID = re.compile(rf"^Invalid user {_FROM}$")
# rsyslog and syslogd fold identical lines.
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<text>.*)\]$")

_SESSION = re.compile(
    r"^pam_unix\((?P<service>[^:)]+):session\): session (?P<what>opened|closed) "
    r"for user (?P<user>[^\s(]+)"
)

_SUDO = re.compile(r"^\s*(?P<user>\S+) : (?P<rest>.*)$")
_SUDO_FIELDS = re.compile(
    r"^(?:(?P<reason>[^;=]+?) ; )?(?:TTY=(?P<tty>\S+) ; )?PWD=(?P<pwd>.*?) ; "
    r"USER=(?P<target>\S+) ; (?:.*?; )?COMMAND=(?P<command>.*)$"
)
_WRONG_PASSWORD = re.compile(r"^(\d+) incorrect password attempts?$")

# "to shadow group" repeats "to group" for the same change.
_CREATED = re.compile(r"^new user: name=(?P<user>[^,]+)")
_ADDED = re.compile(r"^add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")
_GPASSWD = re.compile(
    r"^user (?P<user>\S+) added by (?P<by>\S+) to group (?P<group>\S+)"
)

MAX_CONNECTIONS = 10_000


@dataclass
class SshConnection:
    event: str
    user: str
    ip: str
    port: int


class SshConnections:
    """Links the entries of one ssh connection: by sshd PID, user and time.

    The identifier only depends on the connection's first entry, so the same lines
    read again give the same one.
    """

    def __init__(
        self, find_login: Callable[[int, str, float], Record | None] | None = None
    ) -> None:
        """`find_login` searches the flogs for a login older than this run."""
        self._by_pid: dict[int, SshConnection] = {}
        self._find_login = find_login

    def seen(self, pid: int, user: str, ip: str, port: int, at: float) -> SshConnection:
        """The connection of an entry that names its address."""
        conn = self._by_pid.pop(pid, None)
        if conn is None or (conn.ip, conn.port) != (ip, port):
            conn = SshConnection(f"sshd-{pid}-{int(at)}", user, ip, port)
        conn.user = user
        self._by_pid[pid] = conn  # last in, so the oldest go first
        if len(self._by_pid) > MAX_CONNECTIONS:
            del self._by_pid[next(iter(self._by_pid))]
        return conn

    def session(self, pid: int | None, user: str, at: float) -> SshConnection | None:
        """The connection of a session entry, which only has a PID and a user."""
        if pid is None:
            return None
        conn = self._by_pid.get(pid)
        if conn is not None:
            return conn if conn.user == user else None
        if self._find_login is not None:
            record = self._find_login(pid, user, at)
            if record is not None:
                self.learn(record)
                return self._by_pid.get(pid)
        return None

    def closed(self, pid: int | None) -> None:
        if pid is not None:
            self._by_pid.pop(pid, None)

    def learn(self, record: Record) -> None:
        """Take over a connection already in the flogs."""
        a = record["attributes"]
        pid = a.get("process.pid")
        if pid is None or EVENT_ID not in a:
            return
        if record["event_name"] == "siem.ssh.logout":
            self.closed(pid)
        elif "client.address" in a:
            self._by_pid[pid] = SshConnection(
                a[EVENT_ID],
                a.get("user.name", ""),
                a["client.address"],
                a.get("client.port", 0),
            )


class AuthParser:
    def __init__(
        self, login_services: tuple[str, ...], connections: SshConnections
    ) -> None:
        self._services = frozenset(login_services)
        self.connections = connections

    def parse(self, m: Message) -> list[Entry]:
        if m.tag in SSHD:
            return self._sshd(m)
        if m.tag == "sudo":
            return self._sudo(m)
        if m.tag in {"useradd", "usermod", "gpasswd"}:
            return self._account(m)
        return self._session(m)

    def _sshd(self, m: Message) -> list[Entry]:
        text, count = m.text, 1
        if (repeated := _REPEATED.match(text)) is not None:
            text, count = repeated["text"], int(repeated["n"])
        for kind, pattern in (
            ("login_success", _LOGIN),
            ("login_failure", _FAILED),
            ("invalid_user", _INVALID),
        ):
            found = pattern.match(text)
            if found is None:
                continue
            groups = found.groupdict()
            user, ip, port = groups["user"], groups["ip"], int(groups["port"])
            pid = m.pid or 0
            conn = self.connections.seen(pid, user, ip, port, m.at)
            record = make(
                f"siem.ssh.{kind}",
                m.at,
                f"ssh {kind.replace('_', ' ')} for {user!r} from {ip}:{port}"
                + (f", {count} times" if count > 1 else ""),
                {
                    "user.name": user,
                    "client.address": ip,
                    "client.port": port,
                    "process.pid": pid,
                    "siem.ssh.auth.method": groups.get("method"),
                    "siem.ssh.invalid_user": bool(groups.get("invalid")) or None,
                    "siem.repeated": count if count > 1 else None,
                    EVENT_ID: conn.event,
                },
                INFO if kind == "login_success" else WARN,
            )
            return [Entry("ssh", record)]
        return self._session(m)

    def _session(self, m: Message) -> list[Entry]:
        found = _SESSION.match(m.text)
        if found is None or found["service"] not in self._services:
            return []
        service, user = found["service"], found["user"]
        opened = found["what"] == "opened"
        conn = (
            self.connections.session(m.pid, user, m.at) if service == "sshd" else None
        )
        attributes = {
            "user.name": user,
            "client.address": conn.ip if conn else None,
            "client.port": conn.port if conn else None,
            "process.pid": m.pid,
            "siem.user.service": service,
            EVENT_ID: conn.event if conn else None,
        }
        where = f" from {conn.ip}:{conn.port}" if conn else ""
        what = "login" if opened else "logout"
        entries = [
            Entry(
                "user",
                make(
                    f"siem.user.{what}",
                    m.at,
                    f"{user} logged {'in' if opened else 'out'} through {service}{where}",
                    attributes,
                ),
            )
        ]
        if service == "sshd" and not opened:
            body = f"ssh logout for {user!r}{where}"
            entries.append(
                Entry("ssh", make("siem.ssh.logout", m.at, body, attributes))
            )
            self.connections.closed(m.pid)
        return entries

    def _sudo(self, m: Message) -> list[Entry]:
        head = _SUDO.match(m.text)
        found = _SUDO_FIELDS.match(head["rest"]) if head else None
        if head is None or found is None:
            return self._session(m)
        user, reason, command = head["user"], found["reason"], found["command"]
        attributes = {
            "user.name": user,
            "process.command_line": command,
            "process.working_directory": found["pwd"],
            "siem.sudo.tty": found["tty"],
            "siem.sudo.target_user": found["target"],
        }
        if reason is None:
            body = f"{user} ran as {found['target']}: {command}"
            return [Entry("user", make("siem.user.command", m.at, body, attributes))]
        wrong = _WRONG_PASSWORD.match(reason)
        kind = {
            "user NOT in sudoers": "not_in_sudoers",
            "command not allowed": "not_allowed",
        }.get(reason, "wrong_password" if wrong else "other")
        attributes |= {
            "siem.sudo.failure": kind,
            "siem.sudo.failure_text": reason,
            "siem.sudo.attempts": int(wrong[1]) if wrong else None,
        }
        body = f"{user} could not run as {found['target']} ({reason}): {command}"
        record = make("siem.user.sudo_failed", m.at, body, attributes, WARN)
        return [Entry("user", record)]

    def _account(self, m: Message) -> list[Entry]:
        for pattern in (_CREATED, _ADDED, _GPASSWD):
            found = pattern.match(m.text)
            if found is None:
                continue
            groups = found.groupdict()
            user, group = groups["user"], groups.get("group")
            by = groups.get("by")
            body = f"{user} added to group {group}" if group else f"{user} created"
            attributes = {
                "user.name": user,
                "siem.account.change": "added_to_group" if group else "created",
                "siem.account.group": group,
                "siem.account.by": by,
                "process.executable.name": m.tag,
            }
            record = make(
                "siem.user.account_changed",
                m.at,
                body + (f" by {by}" if by else ""),
                attributes,
                WARN,
            )
            return [Entry("user", record)]
        return []
