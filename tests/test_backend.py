import gzip
import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from conftest import NOW, Siem, access, syslog

from my_siem.backend import Backend
from my_siem.config import UserConfig
from my_siem.flogs.record import EVENT_ID

LOGIN = "Accepted publickey for bob from 10.0.0.5 port 5022 ssh2"
OPENED = "pam_unix(sshd:session): session opened for user bob(uid=1000) by (uid=0)"
CLOSED = "pam_unix(sshd:session): session closed for user bob"


def failed(at: float, port: int = 1) -> str:
    text = f"Failed password for root from 10.0.0.6 port {port} ssh2"
    return syslog(at, "sshd[9]", text)


def test_the_entries_of_an_ssh_connection_share_an_event(siem: Siem) -> None:
    siem.append(
        "auth.log",
        syslog(NOW - 60, "sshd[7]", LOGIN),
        syslog(NOW - 59, "sshd[7]", OPENED),
        syslog(NOW - 9, "sshd[7]", CLOSED),
    )
    siem.start()
    entries = siem.flogs("ssh") + siem.flogs("user")
    assert [r["event_name"] for r in entries] == [
        "siem.ssh.login_success",
        "siem.ssh.logout",
        "siem.user.login",
        "siem.user.logout",
    ]
    assert len({r["attributes"][EVENT_ID] for r in entries}) == 1
    # The closing line has no address: it comes from the login.
    assert {r["attributes"]["client.address"] for r in entries} == {"10.0.0.5"}


def test_a_logout_finds_its_login_days_and_restarts_later(siem: Siem) -> None:
    siem.append("auth.log", syslog(NOW, "sshd[7]", LOGIN))
    siem.start()
    siem.stop()
    siem.clock.now += 5 * 86400
    siem.append("auth.log", syslog(siem.clock.now, "sshd[7]", CLOSED))
    siem.start()
    [logout] = siem.flogs("ssh", "logout")
    assert logout["attributes"]["client.address"] == "10.0.0.5"


def test_http_and_https_are_told_apart_by_the_scheme(siem: Siem) -> None:
    siem.append(
        "access.log",
        access(NOW),
        access(NOW, tail=' "example.org" "https"'),
        access(NOW, tail=""),
    )
    backend = siem.start()
    assert len(siem.flogs("http")) == 2
    assert len(siem.flogs("https")) == 1
    assert backend.status()["access_log_scheme"] is False


def test_a_malformed_request_is_kept(siem: Siem) -> None:
    line = access(NOW, status=400).replace("GET / HTTP/1.1", r"\x16\x03\x01")
    siem.append("access.log", line)
    siem.start()
    [r] = siem.flogs("http")
    assert r["attributes"]["http.response.status_code"] == 400


def test_a_restart_neither_loses_nor_repeats(siem: Siem) -> None:
    siem.append("access.log", *[access(NOW)] * 5)
    siem.start()
    siem.stop()
    # Identical lines, in a file rotated and compressed meanwhile.
    siem.append("access.log", *[access(NOW)] * 3)
    log = siem.var / "access.log"
    (siem.var / "access.log.1.gz").write_bytes(gzip.compress(log.read_bytes()))
    log.write_text(access(NOW + 1))
    siem.clock.now += 10
    siem.start()
    assert len(siem.flogs("http")) == 9


def test_a_crash_after_writing_does_not_repeat_entries(siem: Siem) -> None:
    siem.append("auth.log", *[failed(NOW + i) for i in range(4)])
    siem.start()
    siem.clock.now += 1  # too early for the next save
    siem.append("auth.log", failed(NOW + 4))
    siem.turn()
    assert siem.alerts() == ["ssh_bruteforce"]
    before = siem.names()
    siem.crash()
    backend = siem.start()
    assert siem.names() == before
    siem.clock.now += 10
    siem.turn()
    counts = backend.state.counts["ssh"].to_json(siem.clock.now)["hour"]
    [hour] = counts.values()
    assert hour["siem.ssh.login_failure"] == 5


def test_everything_is_found_again_without_the_state(siem: Siem) -> None:
    siem.append("auth.log", *[failed(NOW + i) for i in range(7)])
    siem.start()
    siem.stop()
    siem.layout.state.write_text("{broken")
    siem.start()
    assert len(siem.flogs("ssh", "login_failure")) == 7
    assert siem.alerts() == ["ssh_bruteforce"]


def test_counting_continues_across_a_restart(siem: Siem) -> None:
    siem.append("auth.log", *[failed(NOW + i) for i in range(4)])
    siem.start()
    siem.append("auth.log", failed(NOW + 5))
    siem.restart()
    assert siem.alerts() == ["ssh_bruteforce"]
    siem.append("auth.log", syslog(NOW + 9, "sshd[3]", LOGIN.replace("0.5", "0.6")))
    siem.restart()
    assert siem.alerts() == ["ssh_bruteforce", "ssh_login_after_bruteforce"]


def test_erasing_a_log_raises_an_alert_without_an_address(siem: Siem) -> None:
    siem.append("auth.log", failed(NOW))
    siem.start()
    os.truncate(siem.var / "auth.log", 0)
    siem.turn()
    siem.clock.now += 11
    siem.turn()
    [alert] = siem.flogs("user", "system_log_tampered")
    assert "client.address" not in alert["attributes"]
    assert alert["attributes"]["log.file.path"].endswith("auth.log")


def test_lines_left_in_an_edited_log_are_not_read_twice(siem: Siem) -> None:
    lines = [failed(NOW + i, port=i + 1) for i in range(3)]
    siem.append("auth.log", *lines)
    siem.start()
    (siem.var / "auth.log").write_text("".join(lines[1:]))  # the first one is gone
    siem.turn()
    siem.clock.now += 11
    siem.turn()
    siem.append("auth.log", failed(NOW + 20, port=9))
    siem.turn()
    ports = [r["attributes"]["client.port"] for r in siem.flogs("ssh")]
    assert ports == [1, 2, 3, 9]


def test_only_one_backend_writes(siem: Siem) -> None:
    siem.start()
    with pytest.raises(RuntimeError, match="another backend"):
        Backend(siem.layout, siem.config)


def test_memory_kills_come_from_the_kernel_log(siem: Siem) -> None:
    text = "[12.3] Out of memory: Killed process 77 (java) total-vm:1kB"
    siem.append("kern.log", syslog(NOW, "kernel", text), syslog(NOW, "eve", text))
    siem.start()
    [r] = siem.flogs("processes")
    assert r["attributes"]["process.executable.name"] == "java"


def test_login_services_are_configurable(siem: Siem) -> None:
    siem.config = replace(siem.config, user_activity=UserConfig(login_services=("su",)))
    text = "pam_unix(su:session): session opened for user root(uid=0) by bob(uid=1000)"
    siem.append("auth.log", syslog(NOW, "su[1]", text))
    siem.start()
    assert siem.names() == ["siem.user.login"]


# --- the prototype's logs ------------------------------------------------------


def old(name: str, at: str = "2026-11-27T14:04:05.000000Z", **a: Any) -> str:
    attributes = {k.replace("__", "."): v for k, v in a.items()}
    record = {
        "timestamp": at,
        "severity_number": 9,
        "severity_text": "INFO",
        "event_name": name,
        "body": name,
        "attributes": attributes,
    }
    return json.dumps(record, separators=(",", ":")) + "\n"


def prototype(siem: Siem, command: str, file: str, *lines: str) -> Path:
    folder = siem.layout.prototype_logs / command
    folder.mkdir(parents=True, exist_ok=True)
    data = ('{"resource":{}}\n' + "".join(lines)).encode()
    path = folder / file
    path.write_bytes(gzip.compress(data) if file.endswith(".gz") else data)
    return path


SSH = {"user__name": "bob", "client__address": "10.0.0.5", "client__port": 5022}


def test_prototype_logs_go_to_their_metric(siem: Siem) -> None:
    files = [
        prototype(
            siem,
            "ssh",
            "ssh.2026-11-27T14Z.jsonl",  # an earlier prototype's name
            old("siem.started"),
            old("siem.ssh.login_success", **SSH, process__pid=7),
            old("siem.ssh.connection.opened", **SSH),
            old("siem.alert.ssh_bruteforce", client__address="10.0.0.5"),
            old("siem.alert.ssh_conn_flood", client__address="10.0.0.5"),
        ),
        prototype(
            siem,
            "http",
            "http.2026-11-27T15+0100.jsonl.gz",
            old("siem.http.request", client__address="1.1.1.1", url__path="/live"),
            old("siem.http.request", siem__import__source="f", url__path="/log"),
            old(
                "siem.http.response",
                siem__import__source="f",
                http__response__status_code=404,
            ),
            old("siem.alert.http_error_scan", client__address="1.1.1.1"),
        ),
        prototype(
            siem,
            "https",
            "https.jsonl",
            old("siem.https.client_hello", client__address="1.1.1.1"),
        ),
    ]
    before = [f.read_bytes() for f in files]
    siem.start()
    names = {m: [r["event_name"] for r in siem.flogs(m)] for m in ("ssh", "packet")}
    assert names["ssh"] == ["siem.ssh.login_success", "siem.alert.ssh_bruteforce"]
    assert sorted(names["packet"]) == [
        "siem.alert.ssh_conn_flood",
        "siem.packet.http_request",
        "siem.packet.opened",
        "siem.packet.tls_hello",
    ]
    request, alert = siem.flogs("http")
    assert request["attributes"]["http.response.status_code"] == 404
    assert request["timestamp"] == "2026-11-27T14:04:05.000000Z"
    assert alert["attributes"]["siem.alert.severity"] == 4
    assert [f.read_bytes() for f in files] == before


def test_migrating_again_only_takes_what_is_new(siem: Siem) -> None:
    one = old("siem.ssh.login_success", **SSH)
    path = prototype(siem, "ssh", "ssh.2026-11-27T15+0100.jsonl", one)
    siem.start()
    siem.crash()
    siem.restart()
    assert len(siem.flogs("ssh")) == 1
    siem.stop()
    path.with_name(path.name + ".gz").write_bytes(
        gzip.compress(path.read_bytes() + one.replace("5022", "5023").encode())
    )
    path.unlink()
    siem.start()
    assert len(siem.flogs("ssh")) == 2


def test_a_migrated_request_gets_its_status_despite_its_alerts(siem: Siem) -> None:
    who = {"siem__import__source": "f", "client__address": "1.1.1.1"}
    prototype(
        siem,
        "http",
        "http.a.jsonl",
        old("siem.http.request", **who, url__path="/.env"),
        old("siem.alert.http_suspicious_request", **who),
        old("siem.alert.http_request_flood", **who),
        old("siem.http.response", **who, http__response__status_code=404),
        old("siem.http.request", **who, url__path="/unanswered"),
        old("siem.alert.http_suspicious_request", **who),
    )
    siem.start()
    assert not siem.flogs("http", "siem.http.reply")
    assert len(siem.flogs("http", "siem.alert.")) == 3
    answered, unanswered = siem.flogs("http", "siem.http.request")
    assert answered["attributes"]["http.response.status_code"] == 404
    assert "http.response.status_code" not in unanswered["attributes"]


@pytest.mark.parametrize("end", ["stop", "crash"])
def test_a_stop_during_the_migration_keeps_the_counts_right(
    siem: Siem, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    monkeypatch.setattr("my_siem.flogs.migrate.BATCH", 2)
    lines = [
        old("siem.ssh.login_failure", f"2026-11-27T14:04:0{i}.500000Z", **SSH)
        for i in range(7)
    ]
    prototype(siem, "ssh", "ssh.a.jsonl", *lines)
    siem.backend = Backend(
        siem.layout, siem.config, clock=siem.clock, proc=siem.proc.root
    )
    siem.backend.step()
    siem.backend.save()
    getattr(siem, end)()
    backend = siem.start()
    assert len(siem.flogs("ssh", "login_failure")) == 7
    [day] = backend.state.counts["ssh"].to_json(siem.clock.now)["day"].values()
    assert day["siem.ssh.login_failure"] == 7


def test_ssh_entries_the_prototype_read_twice_are_migrated_once(siem: Siem) -> None:
    exact = old("siem.ssh.login_success", "2026-11-27T14:04:05.123456Z", **SSH)
    # Nothing tells a repeated line from another event within the same second.
    coarse = old("siem.ssh.login_failure", **SSH)
    prototype(siem, "ssh", "ssh.a.jsonl", exact, exact, coarse, coarse)
    siem.start()
    assert len(siem.flogs("ssh", "login_success")) == 1
    assert len(siem.flogs("ssh", "login_failure")) == 2
    siem.stop()
    prototype(siem, "ssh", "ssh.b.jsonl", exact)
    siem.start()
    assert len(siem.flogs("ssh", "login_success")) == 1


def test_a_migrated_logout_has_the_event_of_its_login(siem: Siem) -> None:
    login = old("siem.ssh.login_success", **SSH, process__pid=7)
    later = "2026-11-27T14:05:05.000000Z"
    logout = old("siem.ssh.logout", later, **SSH, process__pid=19)
    prototype(siem, "ssh", "ssh.a.jsonl", login)
    siem.start()
    siem.stop()
    prototype(siem, "ssh", "ssh.b.jsonl", logout)
    siem.start()
    events = [r["attributes"][EVENT_ID] for r in siem.flogs("ssh")]
    assert len(events) == 2
    assert len(set(events)) == 1


def test_entries_both_have_are_kept_once_whoever_comes_first(siem: Siem) -> None:
    at = NOW - 86400
    line = syslog(at, "sshd[7]", LOGIN)
    stamp = line.split("+")[0] + "Z"
    record = old("siem.ssh.login_success", stamp, **SSH, process__pid=7)
    alert = old("siem.alert.ssh_bruteforce", stamp, client__address="10.0.0.6")
    siem.append("auth.log", line, *[failed(at + i) for i in range(5)])
    prototype(siem, "ssh", "ssh.a.jsonl", record, alert)
    siem.start()
    assert len(siem.flogs("ssh", "login_success")) == 1
    assert siem.alerts() == ["ssh_bruteforce"]
    siem.stop()
    prototype(
        siem,
        "ssh",
        "ssh.b.jsonl",
        old(
            "siem.ssh.login_failure",
            line[:26] + "Z",
            user__name="root",
            client__address="10.0.0.6",
            client__port=1,
        ),
    )
    siem.start()
    assert len(siem.flogs("ssh", "login_failure")) == 5
