"""The alerts the siem raises, with what their detail popup says."""

from collections.abc import Callable
from dataclasses import dataclass

from my_siem.config import Config
from my_siem.flogs.record import ERROR, FATAL, WARN

SEVERITY_SCALE = (
    (1, 3, "unusual, rarely harmful"),
    (4, 6, "scouting or attack attempt"),
    (7, 8, "targeted attempt on an account or on root, or possible success"),
    (9, 9, "likely break-in, check now"),
    (10, 10, "break-in or cover-up, act now"),
)


def meaning(severity: int) -> str:
    return next(text for low, high, text in SEVERITY_SCALE if low <= severity <= high)


def otel_severity(severity: int) -> int:
    if severity <= 3:
        return WARN
    return ERROR if severity <= 8 else FATAL


def duration(seconds: float) -> str:
    """60 -> "60 seconds", 300 -> "5 minutes", 3600 -> "1 hour"."""
    for size, unit in ((3600, "hour"), (60, "minute")):
        # "60 seconds" reads better next to a rate than "1 minute".
        if seconds % size == 0 and (seconds > size or unit == "hour") and seconds:
            n = int(seconds // size)
            return f"{n} {unit}{'s' if n > 1 else ''}"
    return f"{seconds:g} seconds"


def _listed(names: tuple[str, ...], none: str) -> str:
    return ", ".join(names) or none


def _allowed(c: Config) -> str:
    if not (c.ssh.allowed_users or c.ssh.allowed_groups):
        return "Not evaluated: no allowed user or group is configured"
    return (
        f"users: {_listed(c.ssh.allowed_users, 'none')}; "
        f"groups: {_listed(c.ssh.allowed_groups, 'none')}"
    )


@dataclass(frozen=True)
class AlertKind:
    name: str
    metric: str
    severity: int
    what: str
    why: str
    # With the thresholds the backend runs with, not the defaults.
    how: Callable[[Config], str]


ALERTS: dict[str, AlertKind] = {
    a.name: a
    for a in (
        AlertKind(
            "ssh_bruteforce",
            "ssh",
            7,
            "Failed ssh logins.",
            "It catches password guessing and user name guessing over ssh.",
            lambda c: (
                f"sshd entries in auth.log, {c.ssh.fail_threshold} per IP "
                f"within {duration(c.ssh.window)}."
            ),
        ),
        AlertKind(
            "ssh_forbidden_login",
            "ssh",
            10,
            "Successful ssh logins by users who are not allowed to use ssh.",
            "It catches an attacker who got in by changing the ssh configuration or "
            "using a forgotten account.",
            lambda c: (
                "Accepted sshd entries in auth.log, compared to the configured "
                f"allowed users and groups ({_allowed(c)})."
            ),
        ),
        AlertKind(
            "ssh_login_after_bruteforce",
            "ssh",
            9,
            "Successful ssh logins following a brute force.",
            "It catches password guessing that worked.",
            lambda c: (
                "Accepted sshd entries in auth.log, from an IP that raised "
                f"ssh_bruteforce within the last {duration(c.ssh.bruteforce_memory)}."
            ),
        ),
        AlertKind(
            "http_suspicious_request",
            "http",
            6,
            "Content of http requests.",
            "It catches attempts to exploit a web service, and vulnerability scanners.",
            lambda c: (
                "Request line and user agent in access.log, compared to attack patterns."
            ),
        ),
        AlertKind(
            "http_request_flood",
            "http",
            5,
            "Number of http requests.",
            "It catches denial of service attempts and automated tools.",
            lambda c: (
                f"Entries in access.log, {c.http.request_threshold} per IP "
                f"within {duration(c.http.window)}."
            ),
        ),
        AlertKind(
            "http_error_scan",
            "http",
            4,
            "Http replies with a 4xx status.",
            "It catches the search for hidden pages and files.",
            lambda c: (
                f"Status codes in access.log, {c.http.error_threshold} per IP "
                f"within {duration(c.http.window)}."
            ),
        ),
        AlertKind(
            "http_attack_succeeded",
            "http",
            8,
            "Replies to http attack requests.",
            "It catches attacks that may have worked.",
            lambda c: (
                "200 status codes in access.log, for requests matching an attack "
                "pattern (scanner user agents alone do not count)."
            ),
        ),
        AlertKind(
            "sudo_failed_commands",
            "user",
            6,
            "Failed sudo commands.",
            "It catches a user, or a stolen account, testing which commands it can "
            "run as root.",
            lambda c: (
                "Sudo entries in auth.log, "
                f"{c.user_activity.failed_commands_threshold} per user within "
                f"{duration(c.user_activity.failed_commands_window)}."
            ),
        ),
        AlertKind(
            "sudo_failed_passwords",
            "user",
            7,
            "Sudo password failures.",
            "It catches unauthorized sudo tries, such as password guessing from a "
            "stolen session.",
            lambda c: (
                "Sudo entries in auth.log, "
                f"{c.user_activity.failed_passwords_threshold} wrong passwords per "
                f"user within {duration(c.user_activity.failed_passwords_window)}."
            ),
        ),
        AlertKind(
            "sudo_not_in_sudoers",
            "user",
            8,
            "Sudo used by a user who is not in sudoers.",
            "It catches privilege escalation tries from an account that should never "
            "use sudo.",
            lambda c: "Sudo entries in auth.log, on the first one.",
        ),
        AlertKind(
            "system_log_tampered",
            "user",
            10,
            "Size and presence of the system log files.",
            "It catches an attacker erasing their tracks.",
            lambda c: (
                "The followed system log files, when one shrinks or disappears "
                "without a matching rotated copy."
            ),
        ),
        AlertKind(
            "account_changed",
            "user",
            9,
            "New accounts and members of admin groups.",
            "It catches an attacker giving themselves a lasting access.",
            lambda c: (
                "useradd, usermod and gpasswd entries in auth.log. Admin groups: "
                f"{_listed(c.user_activity.admin_groups, 'none')}."
            ),
        ),
        AlertKind(
            "sudo_sensitive_command",
            "user",
            9,
            "Sudo commands on sudoers, authorized_keys, system logs or the siem, and "
            "root shells.",
            "It catches an attacker keeping root access, erasing their tracks or "
            "stopping the siem. Commands typed in a root shell are not in auth.log.",
            lambda c: "COMMAND= of successful sudo entries in auth.log.",
        ),
        AlertKind(
            "web_shell_started",
            "processes",
            10,
            "Shells started by the web server's user.",
            "It catches a web service that was exploited to run commands.",
            lambda c: (
                "execve entries in audit.log for a shell run by the web server's user "
                f"({_listed(c.processes.web_users, 'none')}). Requires auditd."
            ),
        ),
        AlertKind(
            "ssh_conn_flood",
            "packet",
            5,
            "New ssh connections.",
            "It catches ssh scans, brute force tools and denial of service attempts, "
            "even without a login try.",
            lambda c: (
                f"Packet capture on the ssh ports, {c.packet.ssh_conn_threshold} per "
                f"IP within {duration(c.packet.window)}."
            ),
        ),
        AlertKind(
            "https_conn_flood",
            "packet",
            5,
            "New https connections.",
            "It catches denial of service attempts and automated tools, even though "
            "the content is encrypted.",
            lambda c: (
                "Packet capture on the https ports, "
                f"{c.packet.https_conn_threshold} per IP within "
                f"{duration(c.packet.window)}."
            ),
        ),
        AlertKind(
            "https_legacy_tls",
            "packet",
            2,
            "TLS version offered by https clients.",
            "It catches old scanners and tools, and outdated clients whose traffic is "
            "easier to attack.",
            lambda c: (
                "TLS ClientHello in packet capture, at most one alert per IP per "
                f"{duration(c.packet.window)}."
            ),
        ),
    )
}
