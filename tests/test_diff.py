"""Diff logic: what counts as NEW between recon runs, and what does not."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import SCOPE_JSON, FakeClock

from redbounty.demo import DEMO_PROGRAM, seed_demo
from redbounty.diff import RUN_TOOL, DiffError, diff_run, list_runs
from redbounty.store import Program, Scan, Store


@pytest.fixture()
def program(store: Store) -> Program:
    return store.add_program("acme", SCOPE_JSON)


def run(
    store: Store,
    clock: FakeClock,
    program: Program,
    sightings: dict[str, list[str]],
    *,
    status: str = "completed",
) -> Scan:
    """Simulate one pipeline run that sights ``sightings`` (type -> values)."""
    clock.advance(hours=1)
    scan = store.start_scan(program.id, RUN_TOOL)
    clock.advance(minutes=1)
    for kind, values in sightings.items():
        store.upsert_assets(program.id, kind, values, "test")
    clock.advance(minutes=1)
    return store.finish_scan(scan.id, status)


def values(result_group: dict[str, list]) -> dict[str, list[str]]:
    return {kind: [a.value for a in assets] for kind, assets in result_group.items()}


def test_no_runs_is_an_error(store: Store, program: Program) -> None:
    with pytest.raises(DiffError, match="no finished recon run"):
        diff_run(store, program.id)


def test_first_run_is_a_baseline(store: Store, clock: FakeClock, program: Program) -> None:
    first = run(store, clock, program, {"subdomain": ["a.example.com", "b.example.com"]})
    result = diff_run(store, program.id)
    assert result.is_baseline and result.previous is None
    assert result.run.id == first.id
    assert values(result.new) == {"subdomain": ["a.example.com", "b.example.com"]}
    assert result.new_count == 2


def test_only_assets_first_seen_in_the_latest_run_are_new(
    store: Store, clock: FakeClock, program: Program
) -> None:
    first = run(
        store,
        clock,
        program,
        {
            "subdomain": ["a.example.com"],
            "endpoint": ["https://a.example.com/login"],
        },
    )
    second = run(
        store,
        clock,
        program,
        {
            "subdomain": ["a.example.com", "new.example.com"],  # a is re-seen
            "endpoint": ["https://a.example.com/login", "https://a.example.com/admin"],
            "param": ["https://a.example.com/admin?id"],
        },
    )
    result = diff_run(store, program.id)
    assert (result.run.id, result.previous.id if result.previous else None) == (second.id, first.id)
    assert not result.is_baseline
    assert values(result.new) == {
        "subdomain": ["new.example.com"],
        "endpoint": ["https://a.example.com/admin"],
        "param": ["https://a.example.com/admin?id"],
    }
    assert result.total_assets == 5


def test_an_unchanged_rescan_reports_nothing_new(
    store: Store, clock: FakeClock, program: Program
) -> None:
    sightings = {"subdomain": ["a.example.com"], "host": ["https://a.example.com"]}
    run(store, clock, program, sightings)
    run(store, clock, program, sightings)
    result = diff_run(store, program.id)
    assert result.new == {} and result.new_count == 0


def test_an_asset_is_new_only_once(store: Store, clock: FakeClock, program: Program) -> None:
    run(store, clock, program, {"subdomain": ["a.example.com"]})
    run(store, clock, program, {"subdomain": ["a.example.com", "b.example.com"]})
    run(store, clock, program, {"subdomain": ["a.example.com", "b.example.com"]})
    assert diff_run(store, program.id).new == {}


def test_types_are_grouped_in_pipeline_order_and_sorted(
    store: Store, clock: FakeClock, program: Program
) -> None:
    run(
        store,
        clock,
        program,
        {
            "param": ["https://a.example.com/?z", "https://a.example.com/?a"],
            "url": ["https://a.example.com/old"],
            "subdomain": ["b.example.com", "a.example.com"],
        },
    )
    result = diff_run(store, program.id)
    assert list(result.new) == ["subdomain", "url", "param"]
    assert values(result.new)["subdomain"] == ["a.example.com", "b.example.com"]
    assert values(result.new)["param"] == ["https://a.example.com/?a", "https://a.example.com/?z"]


def test_an_older_run_is_diffed_against_its_own_window(
    store: Store, clock: FakeClock, program: Program
) -> None:
    first = run(store, clock, program, {"subdomain": ["a.example.com"]})
    second = run(store, clock, program, {"subdomain": ["a.example.com", "b.example.com"]})
    run(store, clock, program, {"subdomain": ["a.example.com", "b.example.com", "c.example.com"]})

    middle = diff_run(store, program.id, second.id)
    assert (middle.previous.id if middle.previous else None) == first.id
    assert values(middle.new) == {"subdomain": ["b.example.com"]}
    assert values(diff_run(store, program.id, first.id).new) == {"subdomain": ["a.example.com"]}
    assert values(diff_run(store, program.id).new) == {"subdomain": ["c.example.com"]}


def test_unknown_run_id_is_an_error(store: Store, clock: FakeClock, program: Program) -> None:
    run(store, clock, program, {"subdomain": ["a.example.com"]})
    with pytest.raises(DiffError, match="no finished recon run 999"):
        diff_run(store, program.id, 999)


def test_programs_are_isolated(store: Store, clock: FakeClock, program: Program) -> None:
    other = store.add_program("other", SCOPE_JSON)
    run(store, clock, program, {"subdomain": ["a.example.com"]})
    run(store, clock, other, {"subdomain": ["x.example.com"]})
    run(store, clock, program, {"subdomain": ["a.example.com", "b.example.com"]})
    assert values(diff_run(store, program.id).new) == {"subdomain": ["b.example.com"]}
    assert values(diff_run(store, other.id).new) == {"subdomain": ["x.example.com"]}


def test_refused_and_unfinished_runs_are_not_baselines(
    store: Store, clock: FakeClock, program: Program
) -> None:
    first = run(store, clock, program, {"subdomain": ["a.example.com"]})
    run(store, clock, program, {}, status="refused")
    clock.advance(hours=1)
    store.start_scan(program.id, RUN_TOOL)  # never finished
    clock.advance(hours=1)
    store.start_scan(program.id, "httpx")  # a tool row, not a run
    assert [scan.id for scan in list_runs(store, program.id)] == [first.id]
    assert diff_run(store, program.id).is_baseline


def test_a_failed_run_still_counts_and_reports_what_it_found(
    store: Store, clock: FakeClock, program: Program
) -> None:
    run(store, clock, program, {"subdomain": ["a.example.com"]})
    failed = run(store, clock, program, {"subdomain": ["b.example.com"]}, status="failed")
    result = diff_run(store, program.id)
    assert result.run.id == failed.id
    assert values(result.new) == {"subdomain": ["b.example.com"]}


def test_assets_that_disappear_are_reported_as_gone(
    store: Store, clock: FakeClock, program: Program
) -> None:
    run(store, clock, program, {"subdomain": ["a.example.com", "old.example.com"]})
    second = run(store, clock, program, {"subdomain": ["a.example.com"]})
    store.mark_assets_gone(program.id, ["subdomain"], second.started_at)
    result = diff_run(store, program.id)
    assert result.new == {}
    assert values(result.gone) == {"subdomain": ["old.example.com"]}
    assert result.gone_count == 1


def test_a_returning_asset_is_active_again_but_not_new(
    store: Store, clock: FakeClock, program: Program
) -> None:
    run(store, clock, program, {"subdomain": ["flaky.example.com"]})
    second = run(store, clock, program, {})
    store.mark_assets_gone(program.id, ["subdomain"], second.started_at)
    run(store, clock, program, {"subdomain": ["flaky.example.com"]})
    result = diff_run(store, program.id)
    assert result.new == {} and result.gone == {}
    assert store.list_assets(program.id)[0].status == "active"


def test_demo_seed_shows_exactly_the_second_scan_additions(store: Store, tmp_path: Path) -> None:
    """End to end: real pipeline, canned tool output, then the diff."""
    seed_demo(store, tmp_path / "raw")
    program = store.get_program(DEMO_PROGRAM)
    result = diff_run(store, program.id)
    assert not result.is_baseline
    assert values(result.new) == {
        "subdomain": ["staging.example.com"],
        "host": ["https://staging.example.com"],
        "url": ["https://staging.example.com/backup/"],
        "endpoint": [
            "https://api.example.com/v2/export",
            "https://staging.example.com/",
            "https://staging.example.com/debug",
        ],
        "param": [
            "https://api.example.com/v2/export?callback",
            "https://api.example.com/v2/export?format",
            "https://staging.example.com/debug?token",
            "https://staging.example.com/debug?verbose",
        ],
    }
    # Nothing the gate refused was ever stored.
    stored = " ".join(asset.value for asset in store.list_assets(program.id))
    for forbidden in ("admin.example.com", "corp.example.com", "example-partner.net"):
        assert forbidden not in stored


def test_gone_is_reported_by_the_run_that_noticed_whatever_ran_in_between(
    store: Store, clock: FakeClock, program: Program
) -> None:
    run(store, clock, program, {"host": ["https://old.example.com", "https://www.example.com"]})
    # A run that did not look at old.example.com at all (a targeted run, a failed stage).
    run(store, clock, program, {"host": ["https://www.example.com"]})
    third = run(store, clock, program, {"host": ["https://www.example.com"]})
    first_run = list_runs(store, program.id)[0]
    assert store.mark_assets_gone(program.id, ["host"], first_run.finished_at or "") == 1

    result = diff_run(store, program.id)
    assert result.run.id == third.id
    assert values(result.gone) == {"host": ["https://old.example.com"]}
    # ... and the earlier run, which flagged nothing, still shows nothing gone.
    assert diff_run(store, program.id, list_runs(store, program.id)[1].id).gone_count == 0
