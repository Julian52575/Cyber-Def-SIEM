"""Raise alerts from records, whatever their source.

Everything is timed by the records, never by the clock, so a catch-up raises the same alerts
as live entries, at their time.
"""

import grp
import posixpath
import pwd
import re
from collections import deque
from collections.abc import Callable
from typing import Any

from my_siem.alerts import ALERTS, otel_severity
from my_siem.config import Config
from my_siem.entry import Entry
from my_siem.flogs.record import ALERT, EVENT_ID, SEVERITY, Record, at_of, make

# Keys (addresses, users) a detector follows before forgetting the idle ones.
MAX_KEYS = 10_000
SCANNER_RULE = "scanner_user_agent"


class RateDetector:
    """Flag a key that hits `threshold` times within `window` seconds."""

    def __init__(self, threshold: int, window: float) -> None:
        self.threshold = threshold
        self.window = window
        self._hits: dict[str, deque[float]] = {}

    def hit(self, key: str, at: float, times: int = 1) -> bool:
        if len(self._hits) >= MAX_KEYS and key not in self._hits:
            old = at - self.window
            self._hits = {k: h for k, h in self._hits.items() if h and h[-1] > old}
        hits = self._hits.setdefault(key, deque())
        # More than the threshold says nothing more.
        hits.extend([at] * min(times, self.threshold))
        while hits and hits[0] <= at - self.window:
            hits.popleft()
        if len(hits) >= self.threshold:
            # Start counting afresh so an ongoing attack alerts once per burst.
            del self._hits[key]
            return True
        return False


def groups_of(user: str) -> set[str]:
    """The groups of a local account, its primary one included."""
    try:
        primary = pwd.getpwnam(user).pw_gid
    except KeyError:
        primary = None
    return {
        g.gr_name for g in grp.getgrall() if user in g.gr_mem or g.gr_gid == primary
    }


_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "fish"})
_LOGIN_FLAGS = frozenset({"-", "-i", "-l", "--login", "--interactive"})


def opens_root_shell(command: str, target: str) -> bool:
    """`sudo -i`, `sudo bash`, `sudo su -`... but not `sudo bash script.sh`."""
    if target not in {"root", "#0"} or not command:
        return False
    exe, *args = command.split()
    name = posixpath.basename(exe)
    if name in _SHELLS:
        return all(a in _LOGIN_FLAGS for a in args)
    if name == "su":
        words = [a for a in args if a not in _LOGIN_FLAGS]
        return words in ([], ["root"])
    return False


class Detector:
    def __init__(
        self, config: Config, groups: Callable[[str], set[str]] = groups_of
    ) -> None:
        self._cfg = config
        self._groups = groups
        ssh, http = config.ssh, config.http
        user, packet = config.user_activity, config.packet
        self._logins = RateDetector(ssh.fail_threshold, ssh.window)
        self._bruteforced: dict[str, float] = {}
        # Connections whose "Invalid user" entry is still waiting for its "Failed" one.
        self._invalid: dict[str, None] = {}
        self._requests = RateDetector(http.request_threshold, http.window)
        self._errors = RateDetector(http.error_threshold, http.window)
        self._sudo_commands = RateDetector(
            user.failed_commands_threshold, user.failed_commands_window
        )
        self._sudo_passwords = RateDetector(
            user.failed_passwords_threshold, user.failed_passwords_window
        )
        self._sensitive = [re.compile(p) for p in user.sensitive_commands]
        self._floods = {
            "ssh": RateDetector(packet.ssh_conn_threshold, packet.window),
            "https": RateDetector(packet.https_conn_threshold, packet.window),
        }
        self._legacy: dict[str, float] = {}

    def feed(self, record: Record) -> list[Entry]:
        """The alerts this record raises."""
        name, a = record["event_name"], record["attributes"]
        at = at_of(record)
        match name:
            case "siem.ssh.login_failure" | "siem.ssh.invalid_user":
                return self._failed_login(name, a, at)
            case "siem.ssh.login_success":
                return self._login(a, at)
            case "siem.http.request" | "siem.https.request":
                return self._request(a, at)
            case "siem.user.sudo_failed":
                return self._sudo_failed(a, at)
            case "siem.user.command":
                return self._command(a, at)
            case "siem.user.account_changed":
                return self._account(record["body"], a, at)
            case "siem.process.started":
                return self._process(a, at)
            case "siem.packet.opened":
                return self._connection(a, at)
            case "siem.packet.tls_hello":
                return self._tls(a, at)
            case "siem.alert.ssh_bruteforce":
                # Only when past records are fed again, at startup.
                self._bruteforced[a["client.address"]] = at
        return []

    def tampered(self, path: str, what: str, at: float) -> Entry:
        return _alert(
            "system_log_tampered",
            at,
            f"{path} {what}, without a matching rotated copy",
            {"log.file.path": path},
        )

    def _failed_login(self, name: str, a: dict[str, Any], at: float) -> list[Entry]:
        ip, event = a["client.address"], a.get(EVENT_ID, "")
        if name == "siem.ssh.invalid_user":
            if len(self._invalid) >= MAX_KEYS:
                self._invalid.clear()
            self._invalid[event] = None
        elif a.get("siem.ssh.invalid_user") and event in self._invalid:
            # sshd logs "Invalid user" then "Failed": one attempt, two entries.
            del self._invalid[event]
            return []
        if not self._logins.hit(ip, at, a.get("siem.repeated", 1)):
            return []
        if len(self._bruteforced) >= MAX_KEYS:
            old = at - self._cfg.ssh.bruteforce_memory
            self._bruteforced = {k: t for k, t in self._bruteforced.items() if t > old}
        self._bruteforced[ip] = at
        return [self._rate("ssh_bruteforce", at, ip, self._logins, "failed ssh logins")]

    def _login(self, a: dict[str, Any], at: float) -> list[Entry]:
        user, ip = a["user.name"], a["client.address"]
        who = {"user.name": user, "client.address": ip, EVENT_ID: a.get(EVENT_ID)}
        alerts = []
        ssh = self._cfg.ssh
        if (
            (ssh.allowed_users or ssh.allowed_groups)
            and user not in ssh.allowed_users
            and not self._groups(user) & set(ssh.allowed_groups)
        ):
            body = f"{user} logged in from {ip} but is not allowed to use ssh"
            alerts.append(_alert("ssh_forbidden_login", at, body, who))
        bruteforced = self._bruteforced.get(ip)
        if bruteforced is not None and 0 <= at - bruteforced <= ssh.bruteforce_memory:
            body = f"{user} logged in from {ip}, which was guessing passwords"
            alerts.append(_alert("ssh_login_after_bruteforce", at, body, who))
        return alerts

    def _request(self, a: dict[str, Any], at: float) -> list[Entry]:
        ip, status = a["client.address"], a.get("http.response.status_code", 0)
        rules = a.get("siem.http.rules") or []
        alerts = []
        if rules:
            query = a.get("url.query")
            target = a.get("url.path", "") + (f"?{query}" if query else "")
            sent = f"{a.get('http.request.method', '')} {target} ({', '.join(rules)})"
            what = {
                "client.address": ip,
                "siem.http.rules": rules,
                "url.path": a.get("url.path"),
                "url.scheme": a.get("url.scheme"),
                "http.request.header.host": a.get("http.request.header.host"),
                "http.response.status_code": status,
            }
            body = f"{ip} sent {sent}"
            alerts.append(_alert("http_suspicious_request", at, body, what))
            if status == 200 and any(r != SCANNER_RULE for r in rules):
                body = f"{ip} got a 200 reply to {sent}"
                alerts.append(_alert("http_attack_succeeded", at, body, what))
        if self._requests.hit(ip, at):
            alerts.append(
                self._rate(
                    "http_request_flood", at, ip, self._requests, "http requests"
                )
            )
        if 400 <= status < 500 and self._errors.hit(ip, at):
            what_made = "requests answered with 4xx"
            alerts.append(
                self._rate("http_error_scan", at, ip, self._errors, what_made)
            )
        return alerts

    def _sudo_failed(self, a: dict[str, Any], at: float) -> list[Entry]:
        user, kind = a["user.name"], a["siem.sudo.failure"]
        who = {
            "user.name": user,
            "process.command_line": a.get("process.command_line"),
        }
        if kind == "not_in_sudoers":
            body = f"{user} is not in sudoers and tried: {a['process.command_line']}"
            return [_alert("sudo_not_in_sudoers", at, body, who)]
        alerts = []
        if kind in {"wrong_password", "not_allowed"} and self._sudo_commands.hit(
            user, at
        ):
            d = self._sudo_commands
            body = f"{user} failed {d.threshold} sudo commands within {d.window:g}s"
            alerts.append(_alert("sudo_failed_commands", at, body, who | _limits(d)))
        if kind == "wrong_password" and self._sudo_passwords.hit(
            user, at, a.get("siem.sudo.attempts", 1)
        ):
            d = self._sudo_passwords
            body = (
                f"{user} typed at least {d.threshold} wrong sudo passwords "
                f"within {d.window:g}s"
            )
            alerts.append(_alert("sudo_failed_passwords", at, body, who | _limits(d)))
        return alerts

    def _command(self, a: dict[str, Any], at: float) -> list[Entry]:
        target = a.get("siem.sudo.target_user")
        if target is None:
            return []  # seen by auditd, not run through sudo
        user, command = a["user.name"], a.get("process.command_line", "")
        cwd = a.get("process.working_directory") or "/"
        # Relative names count too: `cd /var/log && sudo rm auth.log`.
        paths = [
            posixpath.normpath(posixpath.join(cwd, arg))
            for arg in command.split()[1:]
            if not arg.startswith(("-", "/"))
        ]
        text = " ".join([command, *paths])
        if opens_root_shell(command, target):
            why = "opened a root shell"
        elif any(p.search(text) for p in self._sensitive):
            why = "ran a sensitive command"
        else:
            return []
        who = {"user.name": user, "process.command_line": command}
        body = f"{user} {why} through sudo: {command}"
        return [_alert("sudo_sensitive_command", at, body, who)]

    def _account(self, body: str, a: dict[str, Any], at: float) -> list[Entry]:
        group = a.get("siem.account.group")
        if group is not None and group not in self._cfg.user_activity.admin_groups:
            return []
        what = {"user.name": a["user.name"], "siem.account.group": group}
        return [_alert("account_changed", at, body, what)]

    def _process(self, a: dict[str, Any], at: float) -> list[Entry]:
        cfg = self._cfg.processes
        user, command = a.get("process.user.name"), a.get("process.command_line", "")
        # By what was asked (/bin/sh) and what ran (/usr/bin/dash, behind the link).
        names = {
            posixpath.basename(a.get("process.executable.path", "")),
            posixpath.basename(command.split(" ", 1)[0]),
        }
        if user not in cfg.web_users or names.isdisjoint(cfg.shells):
            return []
        what = {
            "user.name": user,
            "process.pid": a.get("process.pid"),
            "process.command_line": command,
            EVENT_ID: a.get(EVENT_ID),
        }
        body = f"{user} started a shell: {command}"
        return [_alert("web_shell_started", at, body, what)]

    def _connection(self, a: dict[str, Any], at: float) -> list[Entry]:
        app = a.get("network.protocol.name", "")
        detector = self._floods.get(app)
        ip = a["client.address"]
        if detector is None or not detector.hit(ip, at):
            return []
        return [self._rate(f"{app}_conn_flood", at, ip, detector, f"{app} connections")]

    def _tls(self, a: dict[str, Any], at: float) -> list[Entry]:
        ip = a["client.address"]
        last = self._legacy.get(ip)
        if not a.get("siem.packet.legacy_tls") or (
            last is not None and at - last < self._cfg.packet.window
        ):
            return []
        if len(self._legacy) >= MAX_KEYS:
            self._legacy.clear()
        self._legacy[ip] = at
        version = a.get("tls.protocol.version")
        offered = f"{str(a.get('tls.protocol.name')).upper()} {version}"
        what = {"client.address": ip, "tls.protocol.version": version}
        body = f"{ip} offered at most {offered}"
        return [_alert("https_legacy_tls", at, body, what)]

    @staticmethod
    def _rate(name: str, at: float, ip: str, d: RateDetector, what: str) -> Entry:
        body = f"{ip} made {d.threshold} {what} within {d.window:g}s"
        return _alert(name, at, body, {"client.address": ip, **_limits(d)})


def _limits(d: RateDetector) -> dict[str, Any]:
    return {"siem.alert.threshold": d.threshold, "siem.alert.window": d.window}


def _alert(name: str, at: float, body: str, attributes: dict[str, Any]) -> Entry:
    kind = ALERTS[name]
    record = make(
        ALERT + name,
        at,
        body,
        {SEVERITY: kind.severity, **attributes},
        otel_severity(kind.severity),
    )
    return Entry(kind.metric, record)
