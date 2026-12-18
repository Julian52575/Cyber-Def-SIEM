import json
import re

import pytest
from conftest import BOOT, NOW, Siem, syslog
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP
from test_packets import packet
from test_web import rows

from my_siem import state
from my_siem.config import PacketConfig
from my_siem.metrics import METRICS
from my_siem.sources.audit import AuditdWatch
from my_siem.sources.packets import PacketReader
from my_siem.sources.proc import Processes
from my_siem.web.app import create_app

LOGIN = "Accepted publickey for bob from 10.0.0.5 port 5022 ssh2"
OPENED = "pam_unix(sshd:session): session opened for user bob(uid=1000) by (uid=0)"
CLOSED = "pam_unix(sshd:session): session closed for user bob"


def log_in(siem: Siem, pid: int = 7, at: float = NOW - 60, user: str = "bob") -> None:
    siem.append(
        "auth.log",
        syslog(at, f"sshd[{pid}]", LOGIN.replace("bob", user)),
        syslog(at, f"sshd[{pid}]", OPENED.replace("bob", user)),
    )
    siem.proc.run(pid, at - 1)


def pids(siem: Siem, metric: str) -> list[int]:
    return [r["attributes"]["process.pid"] for r in siem.active(metric)]


def page(siem: Siem) -> TestClient:
    return TestClient(create_app(siem.layout, ["testserver"], siem.clock))


# --- sessions --------------------------------------------------------------------


def test_a_session_is_active_until_its_logout(siem: Siem) -> None:
    log_in(siem)
    siem.start()
    assert pids(siem, "ssh") == pids(siem, "user") == [7]
    siem.append("auth.log", syslog(siem.clock.now, "sshd[7]", CLOSED))
    assert pids(siem, "ssh") == pids(siem, "user") == []


def test_a_session_whose_process_ended_is_not_active(siem: Siem) -> None:
    log_in(siem)
    siem.start()
    siem.proc.end(7)
    assert pids(siem, "ssh") == []


def test_another_process_with_the_same_pid_is_not_the_session(siem: Siem) -> None:
    log_in(siem)
    siem.proc.run(7, NOW - 30)
    siem.start()
    assert pids(siem, "ssh") == []


def test_a_login_in_whole_seconds_is_confirmed(siem: Siem) -> None:
    log_in(siem, at=NOW - 60)
    siem.proc.run(7, NOW - 59.1)  # the same second, for a truncated time
    siem.start()
    assert pids(siem, "ssh") == [7]


@pytest.mark.parametrize("stop", [Siem.stop, Siem.crash])
def test_sessions_survive_a_restart(siem: Siem, stop) -> None:  # type: ignore[no-untyped-def]
    log_in(siem)
    siem.start()
    assert pids(siem, "ssh") == [7]
    stop(siem)
    log_in(siem, 8, siem.clock.now)
    siem.start()
    assert pids(siem, "ssh") == [8, 7]


def test_sessions_are_found_in_the_flogs_of_an_older_version(siem: Siem) -> None:
    log_in(siem)
    log_in(siem, 8)
    siem.append("auth.log", syslog(NOW, "sshd[8]", CLOSED))
    siem.start()
    siem.stop()
    siem.proc.run(8, NOW - 61)
    data = json.loads(siem.layout.state.read_text())
    del data["sessions"]
    siem.layout.state.write_text(json.dumps(data))
    siem.start()
    assert pids(siem, "ssh") == [7]


# --- processes -------------------------------------------------------------------


def test_running_processes(siem: Siem) -> None:
    siem.proc.run(10, NOW, "python3 -m  app", name="od) d (name", login="0")
    siem.proc.run(11, NOW, "", name="kworker", flags=0x00200040)
    siem.proc.run(12, NOW, "", name="gone", state="Z")
    siem.proc.run(13, NOW, "", name="bare")
    (siem.proc.root / "14").mkdir()  # ended while it was read
    found = Processes(siem.proc.root).running(BOOT)
    a, b = sorted((r["attributes"] for r in found), key=lambda a: a["process.pid"])
    assert (a["process.pid"], a["process.parent_pid"]) == (10, 1)
    assert a["process.command_line"] == "python3 -m  app"
    assert (a["user.name"], a["process.user.name"]) == ("root", "root")
    assert b["process.command_line"] == "[bare]"
    assert "user.name" not in b


def test_processes_are_active_without_auditd(
    siem: Siem, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(AuditdWatch, "running", lambda _: False)
    siem.proc.run(10, NOW - 5, "nginx -g x", name="nginx")
    siem.start()
    html = page(siem).get("/processes/active").text
    [row] = rows(html)
    assert "nginx -g x" in row
    assert "5s" in row
    assert "<fieldset>" in html
    assert "auditd" not in html


# --- packets ---------------------------------------------------------------------


def test_connections_are_active_once_answered_and_until_closed() -> None:
    reader = PacketReader(PacketConfig())
    reader.read(packet(443, "S"), 100.0)
    reader.read(packet(443, "S"), 101.0)
    assert reader.active() == []
    reader.read(packet(443, "SA", back=True), 102.0)
    [r] = reader.active()
    a = r["attributes"]
    assert r["timestamp"].startswith("1970-01-01T00:01:40")
    assert a["siem.packet.last"].startswith("1970-01-01T00:01:42")
    assert (a["network.protocol.name"], a["siem.packet.packets"]) == ("https", 3)
    reader.read(packet(443, "F"), 103.0)
    assert reader.active() == []


def test_the_list_has_a_maximum_and_the_page_says_so(
    siem: Siem, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(state, "MAX_LISTED", 2)
    backend = siem.start()
    for port in (1, 2, 3):
        ends = {"sport": port, "dport": 22}
        back = {"sport": 22, "dport": port}
        read = backend._capture._reader.read
        read(IP(src="10.0.0.9", dst="10.0.0.1") / TCP(**ends, flags="S"), NOW + port)
        read(IP(src="10.0.0.1", dst="10.0.0.9") / TCP(**back, flags="SA"), NOW + port)
    assert [r["attributes"]["client.port"] for r in siem.active("packet")] == [3, 2]
    html = page(siem).get("/packet/active").text
    assert "only the newest 2 of 3" in html
    assert "before the siem started are unknown" in html
    assert "Packets are not captured" in html  # off in the tests


# --- the page --------------------------------------------------------------------


def test_active_is_between_logs_and_alerts_where_it_exists(siem: Siem) -> None:
    siem.start()
    c = page(siem)
    for section in ("overview", *METRICS):
        has = section == "overview" or METRICS[section].has_active
        assert has == (section not in {"http", "https"})
        nav = c.get(f"/{section}/logs").text.split('class="views"')[1]
        names = re.findall(r">(\w+)</a>", nav.split("</nav>")[0])
        assert names == ["Logs", *(["Active"] if has else []), "Alerts"]
        for path in (f"/{section}/active", f"/api/{section}/active"):
            assert c.get(path).status_code == (200 if has else 404)


def test_active_entries_are_filtered(siem: Siem) -> None:
    log_in(siem, 7, NOW - 5 * 86400)
    log_in(siem, 8, NOW - 60, "eve")
    siem.start()
    c = page(siem)
    # However old: no period unless asked.
    assert len(rows(c.get("/ssh/active").text)) == 2
    for query, user in (
        ("period=1h", "eve"),
        ("to=2026-12-15T00:00", "bob"),
        ("user=bob", "bob"),
        ("user=e*", "eve"),
    ):
        [row] = rows(c.get(f"/ssh/active?{query}").text)
        assert user in row, query
    assert len(rows(c.get("/ssh/active?ip=10.0.*").text)) == 2
    assert rows(c.get("/ssh/active?ip=10.1.*").text) == []
    assert 'role="alert"' in c.get("/ssh/active?ip=nope").text
    data = c.get("/api/ssh/active?user=bob").json()
    assert data["entries"][0]["attributes"]["siem.active.duration"] == 5 * 86400
    assert data["as_of"] == "2026-12-18T12:00:00+01:00"
    assert not data["more"]


def test_the_overview_gathers_and_links_what_is_active(siem: Siem) -> None:
    log_in(siem)
    siem.start()
    c = page(siem)
    html = c.get("/overview/active").text
    sections = " ".join(rows(html))
    assert all(x in sections for x in ("SSH", "User activity", "Processes"))
    assert len(rows(c.get("/overview/active?metric=ssh").text)) == 1
    event = re.findall(r"event=(sshd-7-\d+)", html)[0]
    assert len(rows(c.get(f"/overview/active?event={event}").text)) == 2
    assert '<option value="http">' not in html


def test_the_time_filter_does_not_follow_to_the_active_page(siem: Siem) -> None:
    siem.start()
    html = page(siem).get("/ssh/logs?period=1h&user=bob").text
    links = dict(re.findall(r'href="\.\./ssh/(\w+)\?([^"]*)"', html))
    assert links["active"] == "user=bob"
    assert links["alerts"] == "period=1h&amp;user=bob"


def test_an_old_list_is_reported(siem: Siem) -> None:
    c = page(siem)
    assert "has not listed anything yet" in c.get("/ssh/active").text
    siem.start()
    assert "old: it may have changed" not in c.get("/ssh/active").text
    siem.clock.now += 6
    assert "This list is 6s old" in c.get("/ssh/active").text
    # A list that did not change is still reported as new.
    siem.turn()
    assert "old: it may have changed" not in c.get("/ssh/active").text


def test_what_is_active_is_escaped_and_readable_by_the_group_only(siem: Siem) -> None:
    siem.proc.run(10, NOW, "x <script>alert(1)</script>")
    siem.start()
    for section in ("processes", "overview"):
        assert "<script>alert" not in page(siem).get(f"/{section}/active").text
    assert siem.layout.active.stat().st_mode & 0o777 == 0o640
