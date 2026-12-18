"""journald, through a made-up journalctl."""

import json
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from my_siem.sources import journal
from my_siem.sources.journal import LOGIN_FILTERS, Entry, Journal, parse_entry


def line(cursor: str, message: object = "hello", **fields: object) -> str:
    entry = {
        "MESSAGE": message,
        "__REALTIME_TIMESTAMP": "1797591600123456",
        "__CURSOR": cursor,
        "_PID": "7",
        "SYSLOG_IDENTIFIER": "sshd",
    }
    return json.dumps(entry | fields)


@pytest.fixture
def journalctl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Callable[[str, str], Path]:
    """Installs one that prints some lines then runs `after`; gives where its arguments go."""
    monkeypatch.setenv("PATH", str(tmp_path))
    called = tmp_path / "arguments"

    def install(lines: str, after: str) -> Path:
        (tmp_path / "lines").write_text(lines)
        fake = tmp_path / "journalctl"
        fake.write_text(
            f'#!/bin/sh\necho "$@" >> {called}\n'
            f"while read -r x; do printf '%s\\n' \"$x\"; done < {tmp_path}/lines\n{after}\n"
        )
        fake.chmod(0o755)
        return called

    return install


def read_until(source: Journal, done: Callable[[list[Entry]], bool]) -> list[Entry]:
    got: list[Entry] = []
    end = time.monotonic() + 10
    while not done(got):
        assert time.monotonic() < end, got
        got += source.read(100)
        time.sleep(0.01)
    return got


def test_an_entry_is_read_to_the_microsecond() -> None:
    entry = parse_entry(line("c"))
    assert entry is not None
    assert entry.message.at == 1797591600.123456
    assert (entry.message.tag, entry.message.pid) == ("sshd", 7)
    assert entry.position.startswith("journal:")


def test_a_message_that_is_not_utf8_comes_as_bytes() -> None:
    entry = parse_entry(line("c", [104, 105, 255]))
    assert entry is not None
    assert entry.message.text == "hi\ufffd"


@pytest.mark.parametrize("text", ["", "{}", "[]", line("c", _PID="x")])
def test_other_lines_are_no_entry(text: str) -> None:
    assert parse_entry(text) is None


def test_it_is_followed_and_resumed_after_the_last_entry(
    journalctl: Callable[[str, str], Path],
) -> None:
    called = journalctl(f"{line('c1')}\nnoise\n{line('c2')}\n", "exit 0")
    source = Journal(LOGIN_FILTERS)
    assert [e.cursor for e in read_until(source, lambda x: len(x) == 2)] == ["c1", "c2"]
    saved = source.state()
    source.close()
    assert saved["cursor"] == "c2"

    resumed = Journal(LOGIN_FILTERS, saved)
    read_until(resumed, lambda x: len(x) == 2)
    resumed.close()
    first, second = called.read_text().splitlines()
    assert "--after-cursor" not in first
    assert first.endswith(" ".join(LOGIN_FILTERS))
    assert "--after-cursor=c2" in second


def test_a_journalctl_that_stops_is_reported_then_started_again(
    journalctl: Callable[[str, str], Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    called = journalctl("", "exit 3")
    source = Journal(LOGIN_FILTERS)
    read_until(source, lambda _: source.status()[0] == "failed")
    assert source.status() == ("failed", "journalctl stopped (exit 3)")
    assert len(called.read_text().splitlines()) == 1  # not again right away

    monkeypatch.setattr(journal, "RETRY", 0.0)
    source._retry_at = 0.0
    read_until(source, lambda _: len(called.read_text().splitlines()) > 1)
    source.close()


def test_a_missing_journalctl_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    source = Journal(LOGIN_FILTERS)
    assert source.read(10) == []
    status, detail = source.status()
    assert status == "failed"
    assert "journalctl" in detail
