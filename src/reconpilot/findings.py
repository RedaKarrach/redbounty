"""Finding tracker: manual findings and their status lifecycle.

Lifecycle::

    idea -> testing -> confirmed -> reported
              any of these -> duplicate | invalid   (and back, to reopen)

The one firm rule is that ``reported`` is only reachable from ``confirmed``
(or back from ``duplicate``): a finding is confirmed by hand before it is
reported. Tool hits enter as ``idea`` and stay unverified until moved.
"""

from __future__ import annotations

import re
from typing import Final

from reconpilot.store import FINDING_STATUSES, Finding, NotFoundError, Store

TRANSITIONS: Final[dict[str, frozenset[str]]] = {
    "idea": frozenset({"testing", "confirmed", "duplicate", "invalid"}),
    "testing": frozenset({"idea", "confirmed", "duplicate", "invalid"}),
    "confirmed": frozenset({"testing", "reported", "duplicate", "invalid"}),
    "reported": frozenset({"confirmed", "duplicate", "invalid"}),
    "duplicate": frozenset({"testing", "confirmed", "reported"}),
    "invalid": frozenset({"idea", "testing"}),
}

_CWE_RE: Final = re.compile(r"^(?:cwe[-_ ]?)?(\d{1,5})$", re.IGNORECASE)


class FindingError(Exception):
    """A finding operation was rejected."""


class InvalidTransition(FindingError):
    def __init__(self, current: str, requested: str) -> None:
        allowed = ", ".join(sorted(TRANSITIONS[current]))
        super().__init__(
            f"cannot move a finding from {current!r} to {requested!r}; "
            f"from {current!r} it can go to: {allowed}"
        )
        self.current = current
        self.requested = requested


def normalize_cwe(text: str | None) -> str | None:
    """``79``, ``cwe-79`` and ``CWE-79`` all become ``CWE-79``; blank becomes ``None``."""
    if text is None or not text.strip():
        return None
    match = _CWE_RE.match(text.strip())
    if match is None:
        raise ValueError(f"invalid CWE {text!r}; expected something like CWE-79")
    return f"CWE-{int(match.group(1))}"


def _stamp(store: Store, text: str) -> str:
    return f"[{store.now()[:16]}Z] {text.strip()}"


def _check_asset(store: Store, program_id: int, asset_id: int | None) -> None:
    if asset_id is None:
        return
    try:
        asset = store.get_asset(asset_id)
    except NotFoundError as exc:
        raise FindingError(str(exc)) from exc
    if asset.program_id != program_id:
        raise FindingError(f"asset {asset_id} belongs to a different program")


def add_finding(
    store: Store,
    program_id: int,
    title: str,
    *,
    severity: str = "info",
    cwe: str | None = None,
    asset_id: int | None = None,
    note: str | None = None,
    status: str = "idea",
) -> Finding:
    _check_asset(store, program_id, asset_id)
    return store.add_finding(
        program_id, title,
        severity=severity, cwe=normalize_cwe(cwe), asset_id=asset_id, status=status,
        notes=_stamp(store, note) if note and note.strip() else "",
    )


def update_finding(
    store: Store,
    finding_id: int,
    *,
    status: str | None = None,
    severity: str | None = None,
    title: str | None = None,
    cwe: str | None = None,
    note: str | None = None,
) -> Finding:
    """Change fields; notes are appended, never replaced, and status moves are logged."""
    current = store.get_finding(finding_id)
    lines = [current.notes] if current.notes else []
    if status is not None and status != current.status:
        if status not in FINDING_STATUSES:
            raise ValueError(
                f"invalid finding status {status!r}; expected one of {', '.join(FINDING_STATUSES)}"
            )
        if status not in TRANSITIONS[current.status]:
            raise InvalidTransition(current.status, status)
        lines.append(_stamp(store, f"status: {current.status} -> {status}"))
    if note and note.strip():
        lines.append(_stamp(store, note))
    notes = "\n".join(lines)
    return store.update_finding(
        finding_id,
        status=status, severity=severity, title=title,
        cwe=normalize_cwe(cwe) if cwe is not None else None,
        notes=notes if notes != current.notes else None,
    )


def record_tool_hit(
    store: Store,
    program_id: int,
    *,
    title: str,
    severity: str,
    cwe: str | None,
    asset_id: int | None,
    note: str,
) -> Finding | None:
    """File a tool hit as an ``idea`` unless one with this title already exists.

    An existing finding is left alone whatever its status, so a hit already
    marked ``invalid`` or ``duplicate`` does not come back on the next scan.
    """
    if store.find_finding(program_id, title) is not None:
        return None
    return add_finding(
        store, program_id, title, severity=severity, cwe=cwe, asset_id=asset_id, note=note
    )
