import time
from pathlib import Path

from my_siem.sources.audit import AuditdWatch, AuditParser, decode

AT = "1797591600.123"


def sysc(serial: int, **fields: object) -> str:
    base = {
        "arch": "c000003e",
        "syscall": 59,
        "success": "yes",
        "ppid": 1,
        "pid": 100,
        "auid": 1000,
        "uid": 1000,
        "comm": '"ls"',
        "exe": '"/usr/bin/ls"',
        "key": '"siem_exec"',
    }
    body = " ".join(f"{k}={v}" for k, v in (base | fields).items())
    return (
        f'type=SYSCALL msg=audit({AT}:{serial}): {body}\x1dAUID="bob" UID="www-data"\n'
    )


def rec(serial: int, kind: str, body: str) -> str:
    return f"type={kind} msg=audit({AT}:{serial}): {body}\n"


def feed(parser: AuditParser, *lines: str) -> list[tuple[str, str]]:
    found = [x for i, line in enumerate(lines) for x in parser.parse(line, f"g:{i}")]
    return [(p, e.record["event_name"]) for p, e in found]


def test_a_started_process_is_also_a_command_of_its_login_user() -> None:
    parser = AuditParser()
    lines = [
        sysc(1),
        rec(1, "EXECVE", 'argc=2 a0="ls" a1=2F746D7020'),
        rec(1, "EOE", ""),
    ]
    entries = [e for i, x in enumerate(lines) for _, e in parser.parse(x, f"g:{i}")]
    assert [e.metric for e in entries] == ["processes", "user"]
    a = entries[0].record["attributes"]
    assert (a["user.name"], a["process.user.name"]) == ("bob", "www-data")
    assert a["process.command_line"] == "ls /tmp "


def test_a_service_process_is_no_user_command() -> None:
    lines = [
        sysc(1, auid=4294967295),
        rec(1, "EXECVE", 'argc=1 a0="ls"'),
        rec(1, "EOE", ""),
    ]
    assert feed(AuditParser(), *lines) == [("g:0", "siem.process.started")]


def test_a_sudo_command_is_not_listed_twice() -> None:
    parser = AuditParser()
    parser.sudo_command("bob", "/usr/bin/cat /etc/shadow", float(AT))
    lines = [
        sysc(1, exe='"/usr/bin/cat"', uid=0),
        rec(1, "EXECVE", 'argc=2 a0="cat" a1="/etc/shadow"'),
        rec(1, "EOE", ""),
    ]
    assert [n for _, n in feed(parser, *lines)] == ["siem.process.started"]


def test_a_kill_names_its_target_and_sender() -> None:
    parser = AuditParser()
    parser.parse(sysc(2, syscall=62, a1="9", comm='"bash"', key='"siem_kill"'), "g:0")
    parser.parse(rec(2, "OBJ_PID", 'opid=77 ocomm="nginx"'), "g:1")
    [(_, entry)] = parser.parse(rec(2, "EOE", ""), "g:2")
    a = entry.record["attributes"]
    assert (a["process.pid"], a["process.executable.name"]) == (77, "nginx")
    assert (a["siem.process.signal"], a["siem.process.sender.name"]) == (9, "bash")


def test_a_failed_call_is_no_entry() -> None:
    lines = [
        sysc(1, success="no"),
        rec(1, "EXECVE", 'argc=1 a0="ls"'),
        rec(1, "EOE", ""),
    ]
    assert feed(AuditParser(), *lines) == []


def test_an_event_without_end_is_taken_after_a_while() -> None:
    now = [0.0]
    parser = AuditParser(lambda: now[0])
    feed(parser, sysc(1), rec(1, "EXECVE", 'argc=1 a0="ls"'))
    assert parser.flush() == []
    assert parser.pending
    now[0] = 3.0
    assert len(parser.flush()) == 2
    assert not parser.pending


def test_decodes_quoted_and_hexadecimal_values() -> None:
    assert decode('"a b"') == "a b"
    assert decode("6120C3A9") == "a é"


def test_auditd_is_found_without_systemd_and_looked_for_again(tmp_path: Path) -> None:
    (tmp_path / "1").mkdir()
    (tmp_path / "1" / "comm").write_text("bash\n")
    watch = AuditdWatch(tmp_path)
    assert not watch.running()
    (tmp_path / "2").mkdir()
    (tmp_path / "2" / "comm").write_text("auditd\n")
    assert watch.running()
    (tmp_path / "2" / "comm").write_text("other\n")
    assert not watch.running()


def test_a_long_value_is_read_quickly() -> None:
    lines = [
        sysc(1),
        rec(1, "EXECVE", f'argc=2 a0="ls" {"x" * 50_000} a1[0]=41 a1[1]=42'),
    ]
    parser = AuditParser()
    start = time.perf_counter()
    feed(parser, *lines)
    assert time.perf_counter() - start < 1
    [(_, entry), _] = parser.parse(rec(1, "EOE", ""), "g:2")
    assert entry.record["attributes"]["process.command_line"] == "ls AB"
