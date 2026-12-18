import gzip
import os
import shutil
from pathlib import Path

import pytest
from conftest import Clock

from my_siem.sources.tail import GRACE, LogFile, rotated


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "auth.log"


def read(f: LogFile) -> list[str]:
    return [line.text.strip() for line in f.read(1000)]


def settle(f: LogFile, clock: Clock) -> str | None:
    """What `check` says once the rotated copy had time to show up."""
    first = f.check()
    clock.now += GRACE + 1
    return first or f.check()


def test_first_run_reads_the_copies_then_the_file(log: Path, clock: Clock) -> None:
    log.with_name("auth.log.2.gz").write_bytes(gzip.compress(b"1\n"))
    log.with_name("auth.log.1").write_text("2\n")
    log.write_text("3\n4")
    log.with_name("auth.log.bak").write_text("no\n")
    f = LogFile(log, clock=clock)
    assert read(f) == ["1", "2", "3"]  # "4" is still being written
    with log.open("a") as out:
        out.write("4\n")
    assert read(f) == ["44"]


def test_dated_copies_are_read_oldest_first(log: Path) -> None:
    for name in ("auth.log-20261218", "auth.log-20261217.gz", "auth.log.1"):
        log.with_name(name).touch()
    assert [p.name for p in rotated(log)] == [
        "auth.log-20261217.gz",
        "auth.log-20261218",
        "auth.log.1",
    ]


def test_a_restart_resumes_across_rotation_and_compression(
    log: Path, clock: Clock
) -> None:
    log.write_text("1\n2\n")
    f = LogFile(log, clock=clock)
    assert read(f) == ["1", "2"]
    saved = f.state()
    with log.open("a") as out:
        out.write("3\n")
    log.with_name("auth.log.2.gz").write_bytes(gzip.compress(log.read_bytes()))
    log.with_name("auth.log.1").write_text("4\n")
    log.write_text("5\n")
    again = LogFile(log, saved, clock)
    assert read(again) == ["3", "4", "5"]
    assert again.check() is None


def test_lines_written_to_a_renamed_file_are_not_lost(log: Path, clock: Clock) -> None:
    log.write_text("1\n")
    f = LogFile(log, clock=clock)
    read(f)
    log.rename(log.with_name("auth.log.1"))
    log.write_text("new\n")
    assert settle(f, clock) is None
    with log.with_name("auth.log.1").open("a") as out:
        out.write("late\n")
    assert read(f) == ["late", "new"]


def test_copytruncate_is_a_rotation(log: Path, clock: Clock) -> None:
    log.write_text("1\n")
    f = LogFile(log, clock=clock)
    read(f)
    with log.open("a") as out:
        out.write("2\n")
    shutil.copy(log, log.with_name("auth.log.1"))
    os.truncate(log, 0)
    assert settle(f, clock) is None
    assert read(f) == ["2"]


@pytest.mark.parametrize("how", ["truncate", "delete", "replace"])
def test_a_log_erased_without_a_copy_is_tampering(
    log: Path, clock: Clock, how: str
) -> None:
    log.write_text("1\n2\n")
    f = LogFile(log, clock=clock)
    read(f)
    if how == "truncate":
        os.truncate(log, 0)
    else:
        log.unlink()
    if how == "replace":
        log.write_text("2\n")
    assert f.check() is None  # a copy may still come
    clock.now += GRACE
    what = f.check()
    assert what in {"shrank", "disappeared"}
    clock.now += GRACE
    assert f.check() is None  # once
    log.write_text("fresh start\n")
    assert read(f) == ["fresh start"]


def test_an_erasure_while_stopped_is_seen_at_startup(log: Path, clock: Clock) -> None:
    log.write_text("1\n2\n")
    f = LogFile(log, clock=clock)
    read(f)
    saved = f.state()
    log.write_text("other\n")
    assert "erased" in (LogFile(log, saved, clock).check() or "")
    log.write_text("1\n")
    assert "shrank" in (LogFile(log, saved, clock).check() or "")


def test_a_long_stop_is_not_an_erasure(log: Path, clock: Clock) -> None:
    log.write_text("1\n")
    f = LogFile(log, clock=clock)
    read(f)
    saved = f.state()
    log.write_text("other\n")
    clock.now += 30 * 86400
    assert LogFile(log, saved, clock).check() is None


def test_a_log_that_never_existed_is_no_alert(log: Path, clock: Clock) -> None:
    f = LogFile(log, clock=clock)
    assert read(f) == []
    assert settle(f, clock) is None
    assert f.status()[0] == "failed"
