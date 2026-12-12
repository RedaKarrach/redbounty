from __future__ import annotations

import pytest
from conftest import SCOPE_JSON, FakeClock

from redbounty import findings
from redbounty.findings import FindingError, InvalidTransition
from redbounty.store import FINDING_STATUSES, Program, Store


@pytest.fixture()
def program(store: Store) -> Program:
    return store.add_program("acme", SCOPE_JSON)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("79", "CWE-79"),
        ("cwe-79", "CWE-79"),
        ("CWE_639", "CWE-639"),
        (" CWE 200 ", "CWE-200"),
        ("", None),
        (None, None),
    ],
)
def test_normalize_cwe(text: str | None, expected: str | None) -> None:
    assert findings.normalize_cwe(text) == expected


@pytest.mark.parametrize("text", ["xss", "CWE-", "CWE-79a", "79 80"])
def test_normalize_cwe_rejects_garbage(text: str) -> None:
    with pytest.raises(ValueError):
        findings.normalize_cwe(text)


def test_every_status_has_a_transition_entry() -> None:
    assert set(findings.TRANSITIONS) == set(FINDING_STATUSES)
    for targets in findings.TRANSITIONS.values():
        assert targets <= set(FINDING_STATUSES)


def test_add_finding_starts_as_idea_with_a_dated_note(store: Store, program: Program) -> None:
    asset, _ = store.upsert_asset(program.id, "endpoint", "https://api.example.com/v1", "katana")
    finding = findings.add_finding(
        store,
        program.id,
        "  IDOR on orders  ",
        severity="high",
        cwe="639",
        asset_id=asset.id,
        note="order ids are sequential",
    )
    assert (finding.title, finding.status, finding.severity, finding.cwe) == (
        "IDOR on orders",
        "idea",
        "high",
        "CWE-639",
    )
    assert finding.notes == "[2026-01-01T12:00Z] order ids are sequential"


def test_asset_must_exist_and_belong_to_the_program(store: Store, program: Program) -> None:
    other = store.add_program("other", SCOPE_JSON)
    foreign, _ = store.upsert_asset(other.id, "host", "https://x.example.com", "httpx")
    with pytest.raises(FindingError, match="different program"):
        findings.add_finding(store, program.id, "x", asset_id=foreign.id)
    with pytest.raises(FindingError):
        findings.add_finding(store, program.id, "x", asset_id=999)


def test_full_lifecycle_logs_each_move(store: Store, program: Program, clock: FakeClock) -> None:
    finding = findings.add_finding(store, program.id, "IDOR on orders")
    for status in ("testing", "confirmed", "reported"):
        clock.advance(hours=1)
        finding = findings.update_finding(store, finding.id, status=status)
    assert finding.status == "reported"
    assert finding.notes.splitlines() == [
        "[2026-01-01T13:00Z] status: idea -> testing",
        "[2026-01-01T14:00Z] status: testing -> confirmed",
        "[2026-01-01T15:00Z] status: confirmed -> reported",
    ]


@pytest.mark.parametrize("start", ["idea", "testing", "invalid"])
def test_reported_requires_confirmed_first(store: Store, program: Program, start: str) -> None:
    finding = findings.add_finding(store, program.id, "x", status=start)
    with pytest.raises(InvalidTransition) as excinfo:
        findings.update_finding(store, finding.id, status="reported")
    assert (excinfo.value.current, excinfo.value.requested) == (start, "reported")
    assert store.get_finding(finding.id).status == start


def test_closed_findings_can_be_reopened(store: Store, program: Program) -> None:
    finding = findings.add_finding(store, program.id, "x")
    finding = findings.update_finding(store, finding.id, status="invalid")
    finding = findings.update_finding(store, finding.id, status="testing")
    finding = findings.update_finding(store, finding.id, status="duplicate")
    assert findings.update_finding(store, finding.id, status="confirmed").status == "confirmed"


def test_notes_are_appended_and_other_fields_untouched(store: Store, program: Program) -> None:
    finding = findings.add_finding(store, program.id, "x", severity="low", note="first")
    updated = findings.update_finding(store, finding.id, note="second", severity="high")
    assert updated.notes.splitlines() == ["[2026-01-01T12:00Z] first", "[2026-01-01T12:00Z] second"]
    assert (updated.severity, updated.status, updated.title) == ("high", "idea", "x")
    same = findings.update_finding(store, finding.id, status="idea")  # no-op move
    assert same.notes == updated.notes


def test_invalid_values_are_rejected(store: Store, program: Program) -> None:
    finding = findings.add_finding(store, program.id, "x")
    with pytest.raises(ValueError):
        findings.update_finding(store, finding.id, status="pwned")
    with pytest.raises(ValueError):
        findings.update_finding(store, finding.id, severity="apocalyptic")
    with pytest.raises(ValueError):
        findings.update_finding(store, finding.id, cwe="not-a-cwe")


def test_tool_hits_are_filed_once(store: Store, program: Program) -> None:
    kwargs = {
        "title": "Exposed .git on https://a.example.com",
        "severity": "medium",
        "cwe": "CWE-200",
        "asset_id": None,
        "note": "nuclei",
    }
    first = findings.record_tool_hit(store, program.id, **kwargs)
    assert first is not None and first.status == "idea"
    assert findings.record_tool_hit(store, program.id, **kwargs) is None
    findings.update_finding(store, first.id, status="invalid")
    assert findings.record_tool_hit(store, program.id, **kwargs) is None
    assert len(store.list_findings(program.id)) == 1


def test_a_repeat_hit_adds_a_new_location_only_while_the_finding_is_open(
    store: Store, program: Program
) -> None:
    kwargs = {
        "title": "Backup file on https://a.example.com",
        "severity": "medium",
        "cwe": None,
        "asset_id": None,
    }
    first = findings.record_tool_hit(store, program.id, note="matched at /db.sql", **kwargs)
    assert first is not None
    findings.record_tool_hit(store, program.id, note="matched at /site.zip", **kwargs)
    findings.record_tool_hit(store, program.id, note="matched at /site.zip", **kwargs)  # repeat
    notes = store.get_finding(first.id).notes
    assert notes.count("/db.sql") == 1 and notes.count("/site.zip") == 1

    findings.update_finding(store, first.id, status="invalid")
    closed = store.get_finding(first.id).notes
    findings.record_tool_hit(store, program.id, note="matched at /third.bak", **kwargs)
    assert store.get_finding(first.id).notes == closed


def test_a_noisy_scanner_cannot_grow_a_finding_without_limit(
    store: Store, program: Program
) -> None:
    kwargs = {
        "title": "Noisy on https://a.example.com",
        "severity": "info",
        "cwe": None,
        "asset_id": None,
    }
    first = findings.record_tool_hit(store, program.id, note="matched at /0", **kwargs)
    assert first is not None
    for index in range(1, 50):
        findings.record_tool_hit(store, program.id, note=f"matched at /{index}", **kwargs)
    assert len(store.get_finding(first.id).notes.splitlines()) == findings.MAX_TOOL_NOTES


def test_reported_cannot_be_reached_through_duplicate(store: Store, program: Program) -> None:
    finding = findings.add_finding(store, program.id, "x")
    findings.update_finding(store, finding.id, status="duplicate")
    with pytest.raises(InvalidTransition):
        findings.update_finding(store, finding.id, status="reported")
    for status, targets in findings.TRANSITIONS.items():
        if "reported" in targets:
            assert status == "confirmed"


def test_a_renamed_scanner_hit_is_still_recognised_by_its_key(
    store: Store, program: Program
) -> None:
    kwargs = {
        "title": "Git Config [git-config] on https://a.example.com",
        "severity": "medium",
        "cwe": None,
        "asset_id": None,
        "note": "matched at /.git/config",
        "key": "nuclei:git-config::https://a.example.com",
    }
    first = findings.record_tool_hit(store, program.id, **kwargs)
    assert first is not None and first.dedup_key == kwargs["key"]
    findings.update_finding(store, first.id, status="invalid", title="False positive: git")
    assert findings.record_tool_hit(store, program.id, **kwargs) is None
    assert len(store.list_findings(program.id)) == 1
