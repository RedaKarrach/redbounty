"""Change detection between recon runs.

A run is one ``scans`` row with ``tool = 'pipeline'``. An asset is NEW in a
run when its ``first_seen`` falls inside that run's window: from the run's
start up to the start of the next run. Seeing a known asset again only moves
``last_seen``, so it never shows up as new twice.

An asset is GONE in a run when that run flagged it (``gone_at`` falls inside
the run's window) and nothing has seen it since. The pipeline decides what to
flag; see ``ReconPipeline._mark_gone``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from redbounty.store import ASSET_TYPES, Asset, Scan, Store

RUN_TOOL = "pipeline"
_FINISHED = ("completed", "failed")


class DiffError(Exception):
    """There is nothing to diff."""


@dataclass(frozen=True, slots=True)
class DiffResult:
    run: Scan
    previous: Scan | None
    new: dict[str, list[Asset]] = field(default_factory=dict)
    gone: dict[str, list[Asset]] = field(default_factory=dict)
    total_assets: int = 0

    @property
    def is_baseline(self) -> bool:
        """True for a program's first run, where everything is new by definition."""
        return self.previous is None

    @property
    def new_count(self) -> int:
        return sum(len(assets) for assets in self.new.values())

    @property
    def gone_count(self) -> int:
        return sum(len(assets) for assets in self.gone.values())


def list_runs(store: Store, program_id: int) -> list[Scan]:
    """Finished pipeline runs, oldest first. Refused and unfinished runs are ignored."""
    runs = [s for s in store.list_scans(program_id, tool=RUN_TOOL) if s.status in _FINISHED]
    return sorted(runs, key=lambda scan: (scan.started_at, scan.id))


def _by_type(assets: list[Asset]) -> dict[str, list[Asset]]:
    grouped: dict[str, list[Asset]] = {}
    for kind in ASSET_TYPES:
        matching = sorted((a for a in assets if a.type == kind), key=lambda a: a.value)
        if matching:
            grouped[kind] = matching
    return grouped


def diff_run(store: Store, program_id: int, run_id: int | None = None) -> DiffResult:
    """Diff one run (the latest by default) against the run before it."""
    runs = list_runs(store, program_id)
    if not runs:
        raise DiffError("no finished recon run for this program yet")
    if run_id is None:
        index = len(runs) - 1
    else:
        matches = [i for i, run in enumerate(runs) if run.id == run_id]
        if not matches:
            known = ", ".join(str(run.id) for run in runs)
            raise DiffError(f"no finished recon run {run_id} for this program (runs: {known})")
        index = matches[0]

    run = runs[index]
    previous = runs[index - 1] if index > 0 else None
    following = runs[index + 1] if index + 1 < len(runs) else None

    new = store.list_assets(
        program_id,
        first_seen_since=run.started_at,
        first_seen_before=following.started_at if following else None,
    )
    # What this run flagged and nothing has seen since. An asset that came
    # back later is active again and is not listed for the older run.
    gone: list[Asset] = []
    if previous is not None:
        gone = store.list_assets(
            program_id,
            status="gone",
            gone_since=run.started_at,
            gone_before=following.started_at if following else None,
        )
    return DiffResult(
        run=run,
        previous=previous,
        new=_by_type(new),
        gone=_by_type(gone),
        total_assets=len(store.list_assets(program_id)),
    )
