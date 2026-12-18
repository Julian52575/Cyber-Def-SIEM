from typing import Any

import pytest

from my_siem.alerts import ALERTS
from my_siem.config import Config, SshConfig
from my_siem.detect import Detector, RateDetector, opens_root_shell
from my_siem.flogs.record import SEVERITY, make

T = 1_797_591_600.0


def feed(d: Detector, name: str, at: float = T, **a: Any) -> list[str]:
    attributes = {k.replace("__", "."): v for k, v in a.items()}
    found = d.feed(make(name, at, "", attributes))
    for metric, r in found:
        kind = ALERTS[r["event_name"].removeprefix("siem.alert.")]
        assert metric == kind.metric
        assert r["attributes"][SEVERITY] == kind.severity
    return [r["event_name"].removeprefix("siem.alert.") for _, r in found]


def login(d: Detector, kind: str, at: float, user: str = "bob", **a: Any) -> list[str]:
    who = {"user__name": user, "client__address": "10.0.0.5"}
    return feed(d, f"siem.ssh.{kind}", at, **who, **a)


def test_five_failed_logins_in_a_minute_are_a_bruteforce() -> None:
    d = Detector(Config())
    raised = [login(d, "login_failure", T + i) for i in range(5)]
    assert raised == [[], [], [], [], ["ssh_bruteforce"]]


def test_a_login_in_the_hour_after_a_bruteforce_is_one_alert() -> None:
    d = Detector(Config())
    login(d, "login_failure", T, siem__repeated=5)
    assert login(d, "login_success", T + 3599) == ["ssh_login_after_bruteforce"]
    assert login(d, "login_success", T + 3601) == []


def test_an_invalid_user_attempt_counts_once_for_its_two_entries() -> None:
    d = Detector(Config())
    raised = []
    for i in range(4):
        event = {"siem__event__id": f"e{i}"}
        raised += login(d, "invalid_user", T + i, **event)
        raised += login(
            d, "login_failure", T + i, siem__ssh__invalid_user=True, **event
        )
    assert raised == []


@pytest.mark.parametrize(
    ("ssh", "expected"),
    [
        (SshConfig(), []),
        (SshConfig(allowed_users=("bob",)), []),
        (SshConfig(allowed_groups=("team",)), []),
        (SshConfig(allowed_users=("eve",)), ["ssh_forbidden_login"]),
        (SshConfig(allowed_groups=("other",)), ["ssh_forbidden_login"]),
    ],
)
def test_logins_are_compared_to_the_allowed_users_and_groups(
    ssh: SshConfig, expected: list[str]
) -> None:
    d = Detector(Config(ssh=ssh), groups=lambda _: {"team"})
    assert login(d, "login_success", T) == expected


def sudo(d: Detector, kind: str, at: float, attempts: int | None = None) -> list[str]:
    return feed(
        d,
        "siem.user.sudo_failed",
        at,
        user__name="bob",
        process__command_line="/bin/ls",
        siem__sudo__failure=kind,
        siem__sudo__attempts=attempts,
    )


def test_one_entry_can_report_several_wrong_passwords() -> None:
    d = Detector(Config())
    assert sudo(d, "wrong_password", T, 3) == ["sudo_failed_passwords"]
    assert sudo(d, "wrong_password", T + 70, 1) == []
    assert sudo(d, "wrong_password", T + 300, 1) == ["sudo_failed_passwords"]


def test_failed_sudo_commands_count_entries_not_attempts() -> None:
    d = Detector(Config())
    assert "sudo_failed_commands" not in sudo(d, "wrong_password", T, 3)
    assert sudo(d, "not_allowed", T + 1) == []
    assert sudo(d, "not_allowed", T + 2) == ["sudo_failed_commands"]


def test_not_in_sudoers_only_raises_its_own_alert() -> None:
    d = Detector(Config())
    assert [sudo(d, "not_in_sudoers", T + i) for i in range(4)] == [
        ["sudo_not_in_sudoers"]
    ] * 4


@pytest.mark.parametrize(
    ("command", "cwd", "raised"),
    [
        ("/usr/bin/vim /etc/sudoers.d/x", "/", True),
        ("/usr/bin/tee -a /home/bob/.ssh/authorized_keys", "/", True),
        ("/usr/bin/rm auth.log", "/var/log", True),
        ("/usr/bin/truncate -s0 /var/log/auth.log", "/", True),
        ("/usr/bin/pkill my_siem", "/", True),
        ("/bin/bash", "/", True),
        ("/usr/bin/su -", "/", True),
        ("/bin/bash deploy.sh", "/", False),
        ("/usr/bin/su bob", "/", False),
        ("/usr/bin/apt update", "/home/bob", False),
    ],
)
def test_sensitive_sudo_commands(command: str, cwd: str, raised: bool) -> None:
    got = feed(
        Detector(Config()),
        "siem.user.command",
        user__name="bob",
        process__command_line=command,
        process__working_directory=cwd,
        siem__sudo__target_user="root",
    )
    assert got == (["sudo_sensitive_command"] if raised else [])


def test_a_shell_as_another_user_is_no_root_shell() -> None:
    assert not opens_root_shell("/bin/bash", "postgres")


@pytest.mark.parametrize(
    ("group", "raised"), [(None, True), ("sudo", True), ("games", False)]
)
def test_only_admin_groups_make_an_account_change_an_alert(
    group: str | None, raised: bool
) -> None:
    got = feed(
        Detector(Config()),
        "siem.user.account_changed",
        user__name="eve",
        siem__account__group=group,
    )
    assert got == (["account_changed"] if raised else [])


def request(d: Detector, at: float = T, status: int = 200, rules: Any = None) -> Any:
    return feed(
        d,
        "siem.http.request",
        at,
        client__address="10.0.0.5",
        url__path="/x",
        http__response__status_code=status,
        siem__http__rules=rules,
    )


def test_http_attacks_and_their_success() -> None:
    d = Detector(Config())
    assert request(d, rules=["xss"], status=404) == ["http_suspicious_request"]
    assert request(d, rules=["xss"]) == [
        "http_suspicious_request",
        "http_attack_succeeded",
    ]
    assert request(d, rules=["scanner_user_agent"]) == ["http_suspicious_request"]


def test_http_rates() -> None:
    d = Detector(Config())
    assert [x for i in range(100) for x in request(d, T + i / 10)] == [
        "http_request_flood"
    ]
    assert [x for i in range(20) for x in request(d, T + i, 404)] == ["http_error_scan"]


@pytest.mark.parametrize(
    ("user", "command", "raised"),
    [
        ("www-data", "/bin/sh -c id", True),
        ("www-data", "/usr/sbin/nginx", False),
        ("bob", "/bin/sh", False),
    ],
)
def test_a_shell_of_the_web_server(user: str, command: str, raised: bool) -> None:
    got = feed(
        Detector(Config()),
        "siem.process.started",
        process__user__name=user,
        process__command_line=command,
        process__executable__path="/usr/bin/x",
    )
    assert got == (["web_shell_started"] if raised else [])


def test_connection_floods_and_legacy_tls() -> None:
    d = Detector(Config())

    def opened(app: str, n: int) -> list[str]:
        a = {"client__address": "10.0.0.5", "network__protocol__name": app}
        return [x for _ in range(n) for x in feed(d, "siem.packet.opened", T, **a)]

    assert opened("ssh", 20) == ["ssh_conn_flood"]
    assert opened("https", 99) == []
    assert opened("https", 1) == ["https_conn_flood"]
    assert opened("http", 500) == []
    hello = {"client__address": "10.0.0.5", "siem__packet__legacy_tls": True}
    raised = [feed(d, "siem.packet.tls_hello", T + t, **hello) for t in (0, 30, 61)]
    assert raised == [["https_legacy_tls"], [], ["https_legacy_tls"]]


def test_idle_addresses_are_forgotten(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("my_siem.detect.MAX_KEYS", 10)
    d = RateDetector(5, 60)
    for i in range(1000):
        d.hit(str(i), T + i * 10)
    assert len(d._hits) <= 11
