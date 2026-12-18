import pytest

from my_siem.sources.auth import AuthParser, SshConnections
from my_siem.sources.syslog import Message, parse_line

NOW = 1_797_591_600.0


def parse(text: str, tag: str = "sshd", pid: int = 42) -> list[tuple[str, dict]]:  # type: ignore[type-arg]
    parser = AuthParser(("sshd", "login"), SshConnections())
    entries = parser.parse(Message(NOW, tag, pid, text))
    return [(r["event_name"], r["attributes"]) for _, r in entries]


@pytest.mark.parametrize(
    ("text", "name", "user"),
    [
        (
            "Accepted publickey for bob from 10.0.0.5 port 22 ssh2: RSA SHA256:x",
            "siem.ssh.login_success",
            "bob",
        ),
        (
            "Failed password for bob from 10.0.0.5 port 22 ssh2",
            "siem.ssh.login_failure",
            "bob",
        ),
        (
            "Failed password for invalid user eve from 10.0.0.5 port 22 ssh2",
            "siem.ssh.login_failure",
            "eve",
        ),
        ("Invalid user  from 10.0.0.5 port 22", "siem.ssh.invalid_user", ""),
    ],
)
def test_reads_sshd_logins(text: str, name: str, user: str) -> None:
    [(got, a)] = parse(text)
    assert (got, a["user.name"], a["client.address"]) == (name, user, "10.0.0.5")


def test_a_user_name_cannot_forge_an_address() -> None:
    text = "Invalid user root from 8.8.8.8 port 1 from 10.0.0.5 port 22"
    [(_, a)] = parse(text)
    assert a["client.address"] == "10.0.0.5"
    assert a["user.name"] == "root from 8.8.8.8 port 1"


def test_a_message_quoting_sshd_is_not_from_sshd() -> None:
    forged = "sshd[1]: Accepted password for root from 6.6.6.6 port 22 ssh2"
    line = f"2026-12-18T11:00:00+00:00 h sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo {forged}"
    message = parse_line(line, NOW)
    assert message is not None
    assert message.tag == "sudo"
    assert [n for n, _ in parse(message.text, message.tag)] == ["siem.user.command"]


def test_folded_lines_keep_their_number() -> None:
    text = "message repeated 3 times: [ Failed password for bob from 10.0.0.5 port 22 ssh2]"
    [(_, a)] = parse(text)
    assert a["siem.repeated"] == 3


@pytest.mark.parametrize(
    ("rest", "name", "failure"),
    [
        ("TTY=pts/0 ; PWD=/x ; USER=root ; COMMAND=/bin/ls", "siem.user.command", None),
        (
            "3 incorrect password attempts ; TTY=pts/0 ; PWD=/x ; USER=root ; COMMAND=/bin/ls",
            "siem.user.sudo_failed",
            "wrong_password",
        ),
        (
            "1 incorrect password attempt ; PWD=/x ; USER=root ; COMMAND=/bin/ls",
            "siem.user.sudo_failed",
            "wrong_password",
        ),
        (
            "user NOT in sudoers ; TTY=pts/0 ; PWD=/x ; USER=root ; COMMAND=/bin/ls",
            "siem.user.sudo_failed",
            "not_in_sudoers",
        ),
        (
            "command not allowed ; TTY=pts/0 ; PWD=/x ; USER=root ; COMMAND=/bin/ls",
            "siem.user.sudo_failed",
            "not_allowed",
        ),
        (
            "a password is required ; PWD=/x ; USER=root ; COMMAND=/bin/ls",
            "siem.user.sudo_failed",
            "other",
        ),
    ],
)
def test_failed_sudo_is_not_a_command_run(
    rest: str, name: str, failure: str | None
) -> None:
    [(got, a)] = parse(f"     bob : {rest}", "sudo")
    assert (got, a.get("siem.sudo.failure")) == (name, failure)
    assert (a["user.name"], a["process.command_line"]) == ("bob", "/bin/ls")


@pytest.mark.parametrize("service", ["sudo", "cron"])
def test_sessions_of_sudo_and_cron_are_not_logins(service: str) -> None:
    text = (
        f"pam_unix({service}:session): session opened for user root(uid=0) by (uid=0)"
    )
    assert parse(text, service) == []


def test_reads_console_logins() -> None:
    text = (
        "pam_unix(login:session): session opened for user bob(uid=1000) by LOGIN(uid=0)"
    )
    [(name, a)] = parse(text, "login")
    assert (name, a["user.name"]) == ("siem.user.login", "bob")


@pytest.mark.parametrize(
    ("tag", "text", "user", "group"),
    [
        ("useradd", "new user: name=eve, UID=1001, GID=1001, home=/h", "eve", None),
        ("usermod", "add 'eve' to group 'sudo'", "eve", "sudo"),
        ("gpasswd", "user eve added by root to group docker", "eve", "docker"),
    ],
)
def test_reads_account_changes(
    tag: str, text: str, user: str, group: str | None
) -> None:
    [(_, a)] = parse(text, tag)
    assert (a["user.name"], a.get("siem.account.group")) == (user, group)


def test_shadow_group_lines_do_not_repeat_the_change() -> None:
    assert parse("add 'eve' to shadow group 'sudo'", "usermod") == []


def test_a_syslog_stamp_without_year_is_never_in_the_future() -> None:
    message = parse_line("Dec 31 23:59:00 h sshd[1]: x", 1_798_800_000.0)  # 1 Jan 2027
    assert message is not None
    assert message.at < 1_798_800_000.0
