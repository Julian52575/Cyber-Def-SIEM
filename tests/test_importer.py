import gzip
import json
import shutil
from dataclasses import replace
from typing import Any

import pytest
from conftest import NOW, Siem, access, syslog

from my_siem.config import SshConfig
from my_siem.flogs.files import list_flogs
from my_siem.sources.journal import JournalHistory

DAY = 86400.0


def failed(at: float, port: int = 1) -> str:
    text = f"Failed password for root from 10.0.0.6 port {port} ssh2"
    return syslog(at, "sshd[9]", text)


def new(job: dict[str, Any]) -> list[int]:
    return [r["new"] for r in job["reports"]]


def day_count(siem: Siem, metric: str, name: str) -> int:
    assert siem.backend is not None
    days = siem.backend.state.counts[metric].to_json(siem.clock.now)["day"]
    return sum(d.get(name, 0) for d in days.values())


def restored(siem: Siem, *lines: str) -> None:
    """An old rotated copy, put back while the siem runs."""
    (siem.var / "auth.log.5.gz").write_bytes(gzip.compress("".join(lines).encode()))


def test_nothing_is_added_when_the_siem_has_it_all(siem: Siem) -> None:
    siem.append("auth.log", *[failed(NOW - 60 + i) for i in range(7)])
    siem.append("access.log", *[access(NOW - 50, "/.env", 404)] * 3)
    siem.start()
    before = siem.names()
    job = siem.estimate("auth_log", "access_log")
    assert (job["state"], new(job)) == ("estimated", [0, 0])
    assert [r["read"] for r in job["reports"]] == [8, 6]
    job = siem.import_all()
    assert (job["state"], new(job)) == ("done", [0, 0])
    assert siem.names() == before


def test_a_restored_copy_is_imported_once(siem: Siem) -> None:
    siem.append("auth.log", failed(NOW))
    siem.start()
    restored(siem, *[failed(NOW - DAY + i) for i in range(6)])
    job = siem.estimate("auth_log")
    assert new(job) == [7]  # six failures and their alert
    assert job["packed"] > 0
    assert len(siem.flogs("ssh")) == 1  # an estimate writes nothing
    siem.ask(action="import", estimate=job["id"])
    assert len(siem.flogs("ssh", "login_failure")) == 7
    assert siem.alerts() == ["ssh_bruteforce"]
    assert day_count(siem, "ssh", "siem.ssh.login_failure") == 7
    assert day_count(siem, "ssh", "alerts") == 1

    names = siem.names()
    assert new(siem.import_all()) == [0, 0]
    siem.restart()  # which reads the copies it does not know
    assert siem.names() == names


def test_only_the_period_is_imported(siem: Siem) -> None:
    siem.append("auth.log", failed(NOW))
    siem.start()
    restored(siem, failed(NOW - 5 * DAY), failed(NOW - DAY), failed(NOW - 3600))
    assert new(siem.estimate("auth_log", count=1)) == [1]  # since Paris midnight
    assert new(siem.estimate("auth_log", count=2)) == [2]
    assert new(siem.estimate("auth_log", unit="hour", count=1)) == [0]


def test_deleted_flogs_come_back_and_are_not_counted_twice(siem: Siem) -> None:
    siem.append("access.log", *[access(NOW - DAY + i) for i in range(5)])
    siem.append("access.log", access(NOW))
    siem.start()
    assert day_count(siem, "http", "siem.http.request") == 6
    shutil.rmtree(list_flogs(siem.layout.flogs, "http")[0].path.parent)
    assert len(siem.flogs("http")) == 1
    assert new(siem.import_all("access_log")) == [5]
    assert len(siem.flogs("http")) == 6
    assert day_count(siem, "http", "siem.http.request") == 6


def test_a_new_setting_raises_its_alerts_on_past_entries(siem: Siem) -> None:
    text = "Accepted password for bob from 10.0.0.5 port 22 ssh2"
    siem.append("auth.log", syslog(NOW - 60, "sshd[7]", text))
    siem.start()
    siem.stop()
    siem.config = replace(siem.config, ssh=SshConfig(allowed_users=("eve",)))
    siem.start()
    assert siem.alerts() == []
    assert new(siem.import_all("auth_log")) == [1]
    assert siem.alerts() == ["ssh_forbidden_login"]
    assert new(siem.import_all("auth_log")) == [0]


def test_an_edited_log_does_not_repeat_its_entries(siem: Siem) -> None:
    lines = [failed(NOW - 90 + i, port=i + 1) for i in range(3)]
    siem.append("auth.log", *lines)
    siem.start()
    (siem.var / "auth.log").write_text("".join(lines[1:]))  # every position moves
    siem.turn()
    siem.clock.now += 11
    siem.turn()
    siem.turn()
    assert new(siem.import_all("auth_log")) == [0]


def test_live_entries_go_on_and_are_not_taken_twice(siem: Siem) -> None:
    siem.append("access.log", *[access(NOW - 100 + i / 100) for i in range(5000)])
    backend = siem.start()
    backend.importer.ask(
        {
            "id": "f" * 16,
            "action": "estimate",
            "sources": ["access_log"],
            "unit": "day",
            "count": 1,
        }
    )
    siem.append("access.log", access(NOW))
    backend.step()
    assert backend.importer.job["state"] == "estimating"
    assert len(siem.flogs("http", "siem.http.request")) == 5001
    siem.turn()
    assert new(backend.importer.job) == [0]


def test_prototype_entries_are_recognised(siem: Siem) -> None:
    line = syslog(
        NOW - DAY, "sshd[7]", "Accepted password for bob from 10.0.0.5 port 22 ssh2"
    )
    folder = siem.layout.prototype_logs / "ssh"
    folder.mkdir(parents=True)
    record = {
        "timestamp": line.split("+")[0] + "Z",
        "severity_number": 9,
        "severity_text": "INFO",
        "event_name": "siem.ssh.login_success",
        "body": "x",
        "attributes": {
            "user.name": "bob",
            "client.address": "10.0.0.5",
            "client.port": 22,
            "process.pid": 7,
        },
    }
    (folder / "ssh.a.jsonl").write_text(json.dumps(record) + "\n")
    siem.append("auth.log", failed(NOW))
    siem.start()
    restored(siem, line)
    assert new(siem.import_all("auth_log")) == [0]


def test_a_size_past_the_maximum_is_announced(siem: Siem) -> None:
    siem.append("auth.log", failed(NOW))
    backend = siem.start()
    restored(siem, *[failed(NOW - DAY + i) for i in range(50)])
    backend.store.max_bytes = 500
    [warning] = siem.estimate("auth_log")["warnings"]
    assert warning.startswith("SSH would pass its maximum size")


def test_an_unreadable_log_is_reported(siem: Siem) -> None:
    siem.append("access.log", access(NOW))
    siem.start()
    job = siem.estimate("auth_log", "access_log")
    assert job["state"] == "estimated"
    assert "No such file" in job["reports"][0]["error"]
    assert job["reports"][1]["read"] == 1


@pytest.mark.parametrize(
    "request_",
    [
        {},
        {"action": "delete"},
        {"action": "import", "estimate": "0" * 16},
        {"action": "estimate", "sources": [], "unit": "day", "count": 1},
        {"action": "estimate", "sources": ["/etc/shadow"], "unit": "day", "count": 1},
        {"action": "estimate", "sources": ["auth_log"], "unit": "minute", "count": 1},
        {"action": "estimate", "sources": ["auth_log"], "unit": "day", "count": 101},
        {"action": "estimate", "sources": ["auth_log"], "unit": "day", "count": True},
        {
            "action": "estimate",
            "sources": ["auth_log"],
            "unit": "day",
            "count": 1,
            "id": "../../x",
        },
    ],
)
def test_the_backend_does_not_trust_the_request(
    siem: Siem, request_: dict[str, Any]
) -> None:
    siem.start()
    assert siem.ask(**request_) == {}


def test_an_interrupted_import_is_reported_and_can_be_redone(siem: Siem) -> None:
    siem.append("auth.log", failed(NOW))
    siem.start()
    restored(siem, *[failed(NOW - DAY + i / 100) for i in range(5000)])
    job = siem.estimate("auth_log")
    assert siem.backend is not None
    siem.backend.importer.ask(
        {"id": "a" * 16, "action": "import", "estimate": job["id"]}
    )
    siem.backend.step()
    siem.backend.step()
    siem.crash()
    # The restart reads the restored copy by itself, without repeating what was imported.
    backend = siem.start()
    assert backend.importer.job["state"] == "failed"
    assert len(siem.flogs("ssh", "login_failure")) == 5001
    assert new(siem.import_all("auth_log"))[0] == 0


def test_journald_is_read_to_its_end(tmp_path: Any, monkeypatch: Any) -> None:
    entry = {
        "MESSAGE": "x",
        "__REALTIME_TIMESTAMP": "1",
        "__CURSOR": "c",
        "_PID": "1",
    }
    fake = tmp_path / "journalctl"
    fake.write_text(f"#!/bin/sh\necho '{json.dumps(entry)}'\nexit ${{FAKE_EXIT:-0}}\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    history = JournalHistory((), 0, 10)
    assert [len(b) for b in history.batches()] == [1, 0]
    monkeypatch.setenv("FAKE_EXIT", "1")
    batches = JournalHistory((), 0, 10).batches()
    with pytest.raises(OSError, match="exit 1"):
        list(batches)
