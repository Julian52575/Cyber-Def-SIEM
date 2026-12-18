"""The metrics: one section of the webpage, and one folder of flogs, each."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Metric:
    id: str
    title: str
    # event_name -> what the page calls it
    activities: dict[str, str]
    has_user: bool
    has_ip: bool
    # Whether its source tells what is open or running right now.
    has_active: bool


_REQUEST = "Request and reply"

METRICS: dict[str, Metric] = {
    m.id: m
    for m in (
        Metric(
            "user",
            "User activity",
            {
                "siem.user.login": "Login",
                "siem.user.logout": "Logout",
                "siem.user.command": "Command run",
                "siem.user.sudo_failed": "Failed sudo",
                "siem.user.account_changed": "Account changed",
            },
            has_user=True,
            has_ip=True,
            has_active=True,
        ),
        Metric(
            "ssh",
            "SSH",
            {
                "siem.ssh.login_success": "Login",
                "siem.ssh.login_failure": "Failed login",
                "siem.ssh.invalid_user": "Failed login (invalid user)",
                "siem.ssh.logout": "Logout",
            },
            has_user=True,
            has_ip=True,
            has_active=True,
        ),
        Metric(
            "http",
            "HTTP",
            {
                "siem.http.request": _REQUEST,
                # Only from the prototype, whose request was not kept.
                "siem.http.reply": "Reply alone",
            },
            has_user=False,
            has_ip=True,
            has_active=False,
        ),
        Metric(
            "https",
            "HTTPS",
            {"siem.https.request": _REQUEST},
            has_user=False,
            has_ip=True,
            has_active=False,
        ),
        Metric(
            "processes",
            "Processes",
            {
                "siem.process.started": "Started",
                "siem.process.killed": "Killed",
                "siem.process.oom_killed": "Killed (out of memory)",
            },
            has_user=True,
            has_ip=False,
            has_active=True,
        ),
        Metric(
            "packet",
            "Packet",
            {
                "siem.packet.opened": "Connection opened",
                "siem.packet.closed": "Connection closed",
                "siem.packet.http_request": "HTTP request",
                "siem.packet.http_reply": "HTTP reply",
                "siem.packet.tls_hello": "TLS connection opened",
                "siem.packet.not_tls": "Not TLS on an https port",
            },
            has_user=False,
            has_ip=True,
            has_active=True,
        ),
    )
}
