import gzip
import json
import os
from pathlib import Path

import pytest

from my_siem.clock import add_days
from my_siem.flogs.files import FlogStore, flog_path, list_flogs, read_raw
from my_siem.flogs.record import fragment, make
from my_siem.flogs.rollup import Bucket, Rollup
from my_siem.flogs.search import Query, Searcher
from my_siem.flogs.window import TIERS

NOW = 1_797_591_600.0  # 2026-12-18 12:00 in Paris
HOUR = 3600


def entry(at: float, user: str = "bob", pad: int = 0):  # type: ignore[no-untyped-def]
    return make("siem.ssh.logout", at, "x" * pad, {"user.name": user})


def store(root: Path, cap: int = 10**9, keep: int = 10**9) -> FlogStore:
    return FlogStore(root / "flogs", cap, keep)


def test_files_are_cut_by_paris_hour_in_folders_by_date(tmp_path: Path) -> None:
    s = store(tmp_path)
    s.write("ssh", [entry(1_797_548_400.0)], NOW)  # 23:00 UTC on the 17th
    [f] = list_flogs(s.root, "ssh")
    assert str(f.path.relative_to(s.root)) == (
        "ssh/2026-12-18/ssh.2026-12-18T00+0100.flog.jsonl"
    )
    record = json.loads(f.path.read_text())
    assert list(record) == [
        "timestamp",
        "severity_number",
        "severity_text",
        "event_name",
        "body",
        "attributes",
    ]
    assert record["timestamp"] == "2026-12-17T23:00:00.000000Z"


def test_only_the_owner_writes_and_only_the_group_reads(tmp_path: Path) -> None:
    s = store(tmp_path)
    old = os.umask(0)
    try:
        s.write("ssh", [entry(NOW - 9 * HOUR)], NOW)
        s.sweep(["ssh"], NOW)
        s.write("ssh", [entry(NOW), entry(NOW - 9 * HOUR)], NOW)
    finally:
        os.umask(old)
    files = [p for p in s.root.rglob("*") if p.is_file()]
    assert len(files) == 2
    assert {p.stat().st_mode & 0o777 for p in files} == {0o640}
    folders = [s.root, *(p for p in s.root.rglob("*") if p.is_dir())]
    assert {p.stat().st_mode & 0o777 for p in folders} == {0o750}


def test_late_entries_join_a_compressed_hour(tmp_path: Path) -> None:
    s = store(tmp_path)
    s.write("ssh", [entry(NOW - 9 * HOUR, "a")], NOW)
    s.sweep(["ssh"], NOW)
    s.write("ssh", [entry(NOW - 9 * HOUR + 1, "b")], NOW)
    [f] = list_flogs(s.root, "ssh")
    assert f.path.name.endswith(".flog.jsonl.gz")
    assert len(list(read_raw(f.path))) == 2


def test_the_current_hour_is_not_compressed(tmp_path: Path) -> None:
    s = store(tmp_path)
    s.write("ssh", [entry(NOW)], NOW)
    s.sweep(["ssh"], NOW + 1800)
    assert not list_flogs(s.root, "ssh")[0].compressed


def test_an_interrupted_compression_loses_nothing(tmp_path: Path) -> None:
    s = store(tmp_path)
    s.write("ssh", [entry(NOW - 9 * HOUR)], NOW)
    plain = flog_path(s.root, "ssh", int(NOW - 9 * HOUR))
    plain.with_name(plain.name + ".gz").write_bytes(gzip.compress(b""))
    assert [f.path for f in list_flogs(s.root, "ssh")] == [plain]
    s.sweep(["ssh"], NOW)
    [f] = list_flogs(s.root, "ssh")
    assert f.compressed
    assert len(list(read_raw(f.path))) == 1


def test_space_is_freed_oldest_first_and_never_for_age(tmp_path: Path) -> None:
    s = store(tmp_path, cap=5000, keep=3000)
    years = 3 * 365 * 24 * HOUR
    s.write("ssh", [entry(NOW - years, pad=800)], NOW)
    s.trim("ssh", NOW)
    assert len(list_flogs(s.root, "ssh")) == 1

    s.write("ssh", [entry(NOW - h * HOUR, pad=800) for h in range(1, 6)], NOW)
    assert s.bytes["ssh"] > 5000
    s.trim("ssh", NOW)
    assert s.bytes["ssh"] <= 3000
    left = [f.hour for f in list_flogs(s.root, "ssh")]
    assert left == [int(NOW - 3 * HOUR) + i * HOUR for i in range(3)][-len(left) :]
    assert not (s.root / "ssh" / "2023-12-19").exists()


def test_the_file_being_written_is_never_deleted(tmp_path: Path) -> None:
    s = store(tmp_path, cap=100, keep=50)
    s.write("ssh", [entry(NOW, pad=800)], NOW)
    s.trim("ssh", NOW)
    assert len(list_flogs(s.root, "ssh")) == 1


def test_a_full_disk_keeps_the_entries_for_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    s = store(tmp_path)
    records = [entry(NOW - HOUR), entry(NOW)]
    real = s._append
    calls = []

    def full(path: Path, data: bytes) -> int:
        calls.append(path)
        if len(calls) == 2:
            raise OSError(28, "No space left on device")
        return real(path, data)

    monkeypatch.setattr(s, "_append", full)
    with pytest.raises(OSError):
        s.write("ssh", records, NOW)
    assert len(records) == 1
    s.write("ssh", records, NOW)
    assert sum(len(list(read_raw(f.path))) for f in list_flogs(s.root, "ssh")) == 2


def users(found) -> list[str]:  # type: ignore[no-untyped-def]
    return [r["attributes"]["user.name"] for _, r in found.rows]


def test_search_gives_the_newest_first_by_page_across_metrics(tmp_path: Path) -> None:
    s = store(tmp_path)
    s.write("ssh", [entry(NOW - i * 1000, f"s{i}") for i in range(10)], NOW)
    s.write("user", [entry(NOW - i * 1000 - 1, f"u{i}") for i in range(10)], NOW)
    s.compress_closed()
    search = Searcher(s.root)
    query = Query(NOW - 5 * HOUR, NOW + 1)
    first = search.search(["ssh", "user"], query, limit=3)
    assert users(first) == ["s0", "u0", "s1"]
    assert first.more
    last = search.search(["ssh", "user"], query, skip=18, limit=3)
    assert users(last) == ["s9", "u9"]
    assert not last.more


def test_search_respects_exact_times(tmp_path: Path) -> None:
    s = store(tmp_path)
    s.write("ssh", [entry(NOW + i, f"s{i}") for i in range(5)], NOW)
    found = Searcher(s.root).search(["ssh"], Query(NOW + 1, NOW + 3))
    assert users(found) == ["s2", "s1"]


def test_a_second_search_sees_what_was_added(tmp_path: Path) -> None:
    s, search = store(tmp_path), Searcher(tmp_path / "flogs")
    query = Query(NOW - HOUR, NOW + HOUR)
    s.write("ssh", [entry(NOW, "a"), entry(NOW - 1800, "old")], NOW)
    assert users(search.search(["ssh"], query)) == ["a", "old"]
    s.write("ssh", [entry(NOW + 1, "b")], NOW)
    late = [entry(NOW - 1700, "late")]
    s.write("ssh", late, NOW)
    assert users(search.search(["ssh"], query)) == ["b", "a", "late", "old"]


def test_text_chosen_by_an_attacker_does_not_match_a_field(tmp_path: Path) -> None:
    s = store(tmp_path)
    s.write("ssh", [entry(NOW, 'x","user.name":"root')], NOW)
    query = Query(NOW - 1, NOW + 1, ((fragment("user.name", "root"),),))
    assert Searcher(s.root).search(["ssh"], query).rows == []


def test_a_wide_search_stops_and_says_where(tmp_path: Path) -> None:
    s = store(tmp_path)
    s.write("ssh", [entry(NOW - h * HOUR) for h in range(5)], NOW)
    ticks = iter(range(100))
    search = Searcher(s.root, clock=lambda: float(next(ticks)))
    found = search.search(["ssh"], Query(0, NOW + 1), budget=2)
    assert len(found.rows) == 2
    assert found.reached == int(NOW - HOUR)


def test_days_are_counted_from_paris_midnight() -> None:
    midnight = 1_797_548_400
    r = Rollup()
    r.add(["before"], midnight - 1, NOW)
    r.add(["after"], midnight, NOW)
    days = r.buckets(TIERS["day"], midnight - 1, NOW)
    assert days == [
        Bucket(midnight - 86400, {"before": 1}),
        Bucket(midnight, {"after": 1}),
    ]
    assert Rollup.from_json(r.to_json(NOW)).buckets(
        TIERS["day"], midnight - 1, NOW
    ) == (days)


@pytest.mark.parametrize(
    ("midnight", "hours"), [(1_774_738_800, 23), (1_792_879_200, 25)]
)
def test_dst_days_last_23_or_25_hours(midnight: int, hours: int) -> None:
    assert add_days(midnight, 1) - midnight == hours * HOUR
