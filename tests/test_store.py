from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from conftest import SCOPE_JSON, T0, FakeClock

from redbounty import store as store_module
from redbounty.store import (
    SCHEMA_VERSION,
    DuplicateError,
    NotFoundError,
    Store,
    StoreError,
    to_timestamp,
)


def test_opens_in_wal_mode_with_foreign_keys(store: Store) -> None:
    assert store.journal_mode == "wal"
    assert store.schema_version == SCHEMA_VERSION
    assert store._conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_schema_has_the_expected_tables(store: Store) -> None:
    rows = store._conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    assert {row["name"] for row in rows} == {
        "programs",
        "assets",
        "scans",
        "findings",
        "triage_runs",
    }


def test_reopening_is_idempotent_and_keeps_data(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "rp.db"
    with Store(path) as first:
        first.add_program("acme", SCOPE_JSON)
    with Store(path) as second:
        assert second.schema_version == SCHEMA_VERSION
        assert [p.name for p in second.list_programs()] == ["acme"]


def test_refuses_a_database_from_a_newer_build(tmp_path: Path) -> None:
    path = tmp_path / "rp.db"
    Store(path).close()
    raw = sqlite3.connect(path)
    raw.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    raw.close()
    with pytest.raises(StoreError, match="schema version"):
        Store(path)


def test_failed_migration_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "rp.db"
    Store(path).close()
    broken = (*store_module.MIGRATIONS, "CREATE TABLE extra (id INTEGER); THIS IS NOT SQL;")
    monkeypatch.setattr(store_module, "MIGRATIONS", broken)
    monkeypatch.setattr(store_module, "SCHEMA_VERSION", len(broken))
    with pytest.raises(StoreError, match="migration 2 failed"):
        Store(path)
    raw = sqlite3.connect(path)
    try:
        assert raw.execute("PRAGMA user_version").fetchone()[0] == 1
        tables = {r[0] for r in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "extra" not in tables
    finally:
        raw.close()


# -- programs --------------------------------------------------------------


def test_program_round_trip(store: Store) -> None:
    created = store.add_program("Acme", SCOPE_JSON, rate_limit=3, concurrency=2)
    assert created.platform == "yeswehack"
    assert (created.rate_limit, created.concurrency) == (3, 2)
    assert created.created_at == to_timestamp(T0)
    assert store.get_program(created.id) == created
    assert store.get_program("acme") == created  # names are case-insensitive


def test_program_names_are_unique(store: Store) -> None:
    store.add_program("acme", SCOPE_JSON)
    with pytest.raises(DuplicateError):
        store.add_program("ACME", SCOPE_JSON)


@pytest.mark.parametrize("kwargs", [{"rate_limit": 0}, {"concurrency": 0}])
def test_program_limits_must_be_positive(store: Store, kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        store.add_program("acme", SCOPE_JSON, **kwargs)


def test_unknown_program_raises(store: Store) -> None:
    with pytest.raises(NotFoundError):
        store.get_program("nope")
    with pytest.raises(NotFoundError):
        store.update_program_scope(999, SCOPE_JSON)


# -- assets ----------------------------------------------------------------


def test_upsert_asset_tracks_first_and_last_seen(store: Store, clock: FakeClock) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    asset, created = store.upsert_asset(program.id, "subdomain", "api.example.com", "subfinder")
    assert created
    assert asset.first_seen == asset.last_seen >= to_timestamp(T0)

    clock.advance(hours=6)
    again, created = store.upsert_asset(program.id, "subdomain", "api.example.com", "httpx")
    assert not created
    assert again.id == asset.id
    assert again.first_seen == asset.first_seen
    assert again.last_seen == to_timestamp(T0 + timedelta(hours=6))
    assert again.source == "subfinder"  # first discoverer is kept


def test_assets_are_unique_per_program_and_type(store: Store) -> None:
    acme = store.add_program("acme", SCOPE_JSON)
    other = store.add_program("other", SCOPE_JSON)
    store.upsert_asset(acme.id, "subdomain", "api.example.com", "subfinder")
    _, created_host = store.upsert_asset(acme.id, "host", "api.example.com", "httpx")
    _, created_other = store.upsert_asset(other.id, "subdomain", "api.example.com", "subfinder")
    assert created_host and created_other
    assert len(store.list_assets(acme.id)) == 2
    assert len(store.list_assets(acme.id, type="host")) == 1


def test_list_assets_first_seen_since(store: Store, clock: FakeClock) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    store.upsert_asset(program.id, "subdomain", "old.example.com", "subfinder")
    clock.advance(days=1)
    cutoff = to_timestamp(clock())
    store.upsert_asset(program.id, "subdomain", "old.example.com", "subfinder")
    store.upsert_asset(program.id, "subdomain", "new.example.com", "subfinder")
    fresh = store.list_assets(program.id, first_seen_since=cutoff)
    assert [a.value for a in fresh] == ["new.example.com"]


def test_asset_type_is_validated_in_code_and_in_schema(store: Store) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    with pytest.raises(ValueError):
        store.upsert_asset(program.id, "exploit", "x", "manual")
    with pytest.raises(sqlite3.IntegrityError):
        store._conn.execute(
            "INSERT INTO assets (program_id, type, value, source, first_seen, last_seen)"
            " VALUES (?, 'exploit', 'x', 'manual', 't', 't')",
            (program.id,),
        )


def test_asset_requires_an_existing_program(store: Store) -> None:
    with pytest.raises(NotFoundError):
        store.upsert_asset(999, "subdomain", "api.example.com", "subfinder")


# -- scans -----------------------------------------------------------------


def test_scan_lifecycle(store: Store, clock: FakeClock) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    scan = store.start_scan(program.id, "subfinder")
    assert (scan.status, scan.finished_at) == ("running", None)
    clock.advance(minutes=2)
    done = store.finish_scan(scan.id, "completed", raw_path="raw/1/subfinder.txt")
    assert done.status == "completed"
    assert done.finished_at == to_timestamp(T0 + timedelta(minutes=2))
    assert done.raw_path == "raw/1/subfinder.txt"
    with pytest.raises(ValueError):
        store.finish_scan(scan.id, "exploded")


def test_list_scans_newest_first(store: Store, clock: FakeClock) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    first = store.start_scan(program.id, "subfinder")
    clock.advance(hours=1)
    second = store.start_scan(program.id, "httpx")
    assert [s.id for s in store.list_scans(program.id)] == [second.id, first.id]
    assert [s.id for s in store.list_scans(program.id, tool="subfinder")] == [first.id]


# -- findings --------------------------------------------------------------


def test_finding_lifecycle(store: Store) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    asset, _ = store.upsert_asset(program.id, "url", "https://api.example.com/v1", "katana")
    finding = store.add_finding(program.id, "IDOR on /v1/orders", asset_id=asset.id)
    assert (finding.status, finding.severity, finding.notes) == ("idea", "info", "")

    updated = store.update_finding(
        finding.id, status="confirmed", severity="high", cwe="CWE-639", notes="repro ok"
    )
    assert (updated.status, updated.severity, updated.cwe) == ("confirmed", "high", "CWE-639")
    assert updated.title == finding.title
    assert [f.id for f in store.list_findings(program.id, status="confirmed")] == [finding.id]
    assert store.list_findings(program.id, status="idea") == []


def test_finding_enums_are_validated(store: Store) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    with pytest.raises(ValueError):
        store.add_finding(program.id, "x", severity="catastrophic")
    finding = store.add_finding(program.id, "x")
    with pytest.raises(ValueError):
        store.update_finding(finding.id, status="pwned")
    with pytest.raises(NotFoundError):
        store.update_finding(999, status="testing")


def test_deleting_a_program_cascades(store: Store) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    store.upsert_asset(program.id, "subdomain", "api.example.com", "subfinder")
    store.start_scan(program.id, "subfinder")
    store.add_finding(program.id, "x")
    store.add_triage_run(program.id, "3 hits", "[]")
    with store._conn:
        store._conn.execute("DELETE FROM programs WHERE id = ?", (program.id,))
    for table in ("assets", "scans", "findings", "triage_runs"):
        assert store._conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


def test_timestamps_are_strictly_increasing_on_a_stalled_clock(store: Store) -> None:
    stamps = [store.now() for _ in range(5)]
    assert stamps == sorted(set(stamps))
    assert stamps[0] == to_timestamp(T0)


def test_a_scan_starts_strictly_after_earlier_sightings(store: Store) -> None:
    """The invariant diff relies on, even when the clock does not move."""
    program = store.add_program("acme", SCOPE_JSON)
    asset, _ = store.upsert_asset(program.id, "subdomain", "a.example.com", "subfinder")
    scan = store.start_scan(program.id, "pipeline")
    later, _ = store.upsert_asset(program.id, "subdomain", "b.example.com", "subfinder")
    assert asset.first_seen < scan.started_at < later.first_seen


def test_naive_timestamps_are_rejected() -> None:
    with pytest.raises(ValueError):
        to_timestamp(datetime(2026, 1, 1))


def test_timestamps_never_go_back_when_the_system_clock_does(tmp_path: Path) -> None:
    path = tmp_path / "clock.db"
    later = FakeClock(T0 + timedelta(hours=2))
    with Store(path, clock=later) as first:
        program = first.add_program("acme", SCOPE_JSON)
        first.upsert_assets(program.id, "subdomain", ["a.example.com"], "test")
    with Store(path, clock=FakeClock(T0)) as second:  # the clock stepped back two hours
        scan = second.start_scan(program.id, "pipeline")
        (asset,) = second.list_assets(program.id)
        assert scan.started_at > asset.last_seen


def test_scans_left_running_by_a_killed_process_are_closed(store: Store) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    stuck = store.start_scan(program.id, "pipeline")
    done = store.finish_scan(store.start_scan(program.id, "httpx").id, "completed")
    assert store.fail_unfinished_scans(program.id) == 1
    assert store.get_scan(stuck.id).status == "failed"
    assert store.get_scan(stuck.id).finished_at is not None
    assert store.get_scan(done.id).status == "completed"


def test_gone_at_is_set_when_flagged_and_cleared_on_return(store: Store, clock: FakeClock) -> None:
    program = store.add_program("acme", SCOPE_JSON)
    store.upsert_assets(program.id, "host", ["https://a.example.com"], "test")
    clock.advance(hours=1)
    cutoff = store.now()
    assert store.mark_assets_gone(program.id, ["host"], cutoff) == 1
    (asset,) = store.list_assets(program.id)
    assert asset.status == "gone" and asset.gone_at is not None and asset.gone_at > cutoff
    store.upsert_assets(program.id, "host", ["https://a.example.com"], "test")
    (asset,) = store.list_assets(program.id)
    assert asset.status == "active" and asset.gone_at is None
