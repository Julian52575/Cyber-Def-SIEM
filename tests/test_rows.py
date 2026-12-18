"""What the tables show of an entry."""

from typing import Any

import pytest
from conftest import NOW

from my_siem.flogs.record import make
from my_siem.web.rows import columns, row


def shown(section: str, **attributes: Any) -> dict[str, str]:
    """The cells of an entry, by column; attribute names have _ for their dots."""
    named = {k.replace("__", "."): v for k, v in attributes.items()}
    r = row(section, False, section, make("siem.x", NOW, "body", named))
    texts = [c["text"] for c in r["cells"]]
    return dict(zip(columns(section, False), texts, strict=True))


@pytest.mark.parametrize(
    ("attributes", "detail"),
    [
        ({"process__command_line": "ls -l"}, "ls -l"),
        (
            {
                "process__command_line": "ls",
                "siem__sudo__failure_text": "user NOT in sudoers",
            },
            "ls (user NOT in sudoers)",
        ),
        ({"siem__account__change": "created"}, "account created"),
        (
            {
                "siem__account__change": "added_to_group",
                "siem__account__group": "sudo",
                "siem__account__by": "root",
            },
            "added to group sudo by root",
        ),
        ({"siem__user__service": "sshd"}, "through sshd"),
        ({}, "–"),
    ],
)
def test_user_activity_is_detailed(attributes: dict[str, str], detail: str) -> None:
    assert shown("user", **attributes)["Details"] == detail


@pytest.mark.parametrize(
    ("attributes", "detail"),
    [
        (
            {
                "http__request__method": "GET",
                "url__path": "/a",
                "url__query": "b=1",
                "http__request__header__host": "e.org",
            },
            "GET /a?b=1 (e.org)",
        ),
        (
            {"http__request__method": "GET", "url__path": "/a"},
            "GET /a (no host)",
        ),
        ({"http__response__status_code": 404}, "status 404"),
        (
            {
                "tls__protocol__version": "1.3",
                "tls__server_name": "e.org",
                "tls__client__supported_alpn": ["h2", "http/1.1"],
            },
            "e.org, TLS 1.3, h2, http/1.1",
        ),
        ({"tls__protocol__version": "1.0"}, "no server name, TLS 1.0"),
        (
            {
                "siem__packet__duration": 60,
                "siem__packet__packets": 3,
                "siem__packet__bytes": 10,
            },
            "1m 0s, 3 packets, 10 B",
        ),
        ({"siem__packet__plaintext_http": True}, "plaintext HTTP"),
        ({}, "–"),
    ],
)
def test_packets_are_detailed(attributes: dict[str, Any], detail: str) -> None:
    assert shown("packet", **attributes)["Details"] == detail


def test_addresses_have_their_port_and_ipv6_its_brackets() -> None:
    cells = shown(
        "packet",
        client__address="2001:db8::1",
        client__port=5,
        server__address="10.0.0.1",
        server__port=443,
    )
    assert cells["Client"] == "[2001:db8::1]:5"
    assert cells["Server"] == "10.0.0.1:443"


def test_a_killed_process_names_its_sender() -> None:
    cells = shown(
        "processes",
        siem__process__signal=9,
        siem__process__sender__name="bash",
        siem__process__sender__pid=12,
    )
    assert cells["Killed by"] == "signal 9 from bash (12)"
    assert shown("processes")["Killed by"] == "–"


def test_a_reply_has_its_size() -> None:
    assert shown("http", http__response__body__size=2048)["Size"] != "–"
    assert shown("http")["Size"] == "–"
