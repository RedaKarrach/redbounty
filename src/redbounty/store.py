"""SQLite access layer and schema migrations.

One database file, WAL journal, foreign keys on. Migrations are ordered SQL
scripts keyed by ``PRAGMA user_version``; each runs in its own transaction so a
failed migration leaves the previous schema intact.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from typing import Any, Final

ASSET_TYPES: Final = ("subdomain", "host", "url", "endpoint", "param")
ASSET_STATUSES: Final = ("active", "gone")
SCAN_STATUSES: Final = ("running", "completed", "failed", "refused")
FINDING_STATUSES: Final = ("idea", "testing", "confirmed", "reported", "duplicate", "invalid")
SEVERITIES: Final = ("info", "low", "medium", "high", "critical")

DEFAULT_RATE_LIMIT: Final = 5  # requests per second, per program
DEFAULT_CONCURRENCY: Final = 5

# Migrations are append-only. Never edit a script that has shipped; add a new one.
MIGRATIONS: Final[tuple[str, ...]] = (
    # 1: initial schema
    """
    CREATE TABLE programs (
        id          INTEGER PRIMARY KEY,
        name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
        platform    TEXT    NOT NULL DEFAULT 'yeswehack',
        scope_json  TEXT    NOT NULL,
        rate_limit  INTEGER NOT NULL DEFAULT 5 CHECK (rate_limit > 0),
        concurrency INTEGER NOT NULL DEFAULT 5 CHECK (concurrency > 0),
        created_at  TEXT    NOT NULL
    );

    CREATE TABLE assets (
        id          INTEGER PRIMARY KEY,
        program_id  INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
        type        TEXT    NOT NULL
                    CHECK (type IN ('subdomain','host','url','endpoint','param')),
        value       TEXT    NOT NULL,
        source      TEXT    NOT NULL,
        first_seen  TEXT    NOT NULL,
        last_seen   TEXT    NOT NULL,
        status      TEXT    NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active','gone')),
        gone_at     TEXT,
        UNIQUE (program_id, type, value)
    );
    CREATE INDEX idx_assets_program_first_seen ON assets (program_id, first_seen);

    CREATE TABLE scans (
        id          INTEGER PRIMARY KEY,
        program_id  INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
        tool        TEXT    NOT NULL,
        started_at  TEXT    NOT NULL,
        finished_at TEXT,
        raw_path    TEXT,
        status      TEXT    NOT NULL DEFAULT 'running'
                    CHECK (status IN ('running','completed','failed','refused'))
    );
    CREATE INDEX idx_scans_program_started ON scans (program_id, started_at);

    CREATE TABLE findings (
        id          INTEGER PRIMARY KEY,
        program_id  INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
        asset_id    INTEGER REFERENCES assets(id) ON DELETE SET NULL,
        title       TEXT    NOT NULL,
        severity    TEXT    NOT NULL DEFAULT 'info'
                    CHECK (severity IN ('info','low','medium','high','critical')),
        cwe         TEXT,
        status      TEXT    NOT NULL DEFAULT 'idea'
                    CHECK (status IN ('idea','testing','confirmed',
                                      'reported','duplicate','invalid')),
        notes       TEXT    NOT NULL DEFAULT '',
        created_at  TEXT    NOT NULL,
        dedup_key   TEXT
    );
    CREATE INDEX idx_findings_program_status ON findings (program_id, status);
    CREATE UNIQUE INDEX idx_findings_dedup ON findings (program_id, dedup_key)
        WHERE dedup_key IS NOT NULL;

    CREATE TABLE triage_runs (
        id            INTEGER PRIMARY KEY,
        program_id    INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
        input_summary TEXT    NOT NULL,
        model_output  TEXT    NOT NULL,
        created_at    TEXT    NOT NULL
    );
    """,
)

SCHEMA_VERSION: Final = len(MIGRATIONS)


class StoreError(Exception):
    """Base class for storage errors."""


class NotFoundError(StoreError):
    """The requested row does not exist."""


class DuplicateError(StoreError):
    """A uniqueness constraint would be violated."""


@dataclass(frozen=True, slots=True)
class Program:
    id: int
    name: str
    platform: str
    scope_json: str
    rate_limit: int
    concurrency: int
    created_at: str


@dataclass(frozen=True, slots=True)
class Asset:
    id: int
    program_id: int
    type: str
    value: str
    source: str
    first_seen: str
    last_seen: str
    status: str
    gone_at: str | None  # when a run flagged it as no longer seen


@dataclass(frozen=True, slots=True)
class Scan:
    id: int
    program_id: int
    tool: str
    started_at: str
    finished_at: str | None
    raw_path: str | None
    status: str


@dataclass(frozen=True, slots=True)
class Finding:
    id: int
    program_id: int
    asset_id: int | None
    title: str
    severity: str
    cwe: str | None
    status: str
    notes: str
    created_at: str
    dedup_key: str | None  # stable identity of a scanner hit; None for manual findings


@dataclass(frozen=True, slots=True)
class TriageRun:
    id: int
    program_id: int
    input_summary: str
    model_output: str
    created_at: str


def utc_now() -> datetime:
    return datetime.now(UTC)


def to_timestamp(moment: datetime) -> str:
    """Fixed-width ISO-8601 UTC, so string comparison equals time comparison."""
    if moment.tzinfo is None:
        raise ValueError("naive datetime; timestamps must be timezone-aware")
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def _require(value: str, allowed: tuple[str, ...], what: str) -> str:
    if value not in allowed:
        raise ValueError(f"invalid {what} {value!r}; expected one of {', '.join(allowed)}")
    return value


class Store:
    """Thin, typed wrapper around one SQLite connection."""

    def __init__(
        self,
        path: Path | str,
        *,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.path = Path(path)
        self._clock = clock
        self._last_issued: datetime | None = None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = NORMAL")
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._migrate()
            self._last_issued = self._latest_stored()
        except Exception:
            self._conn.close()
            raise

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    @property
    def schema_version(self) -> int:
        return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    @property
    def journal_mode(self) -> str:
        return str(self._conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()

    def _migrate(self) -> None:
        current = self.schema_version
        if current > SCHEMA_VERSION:
            raise StoreError(
                f"{self.path} has schema version {current}, but this build only "
                f"understands up to {SCHEMA_VERSION}; upgrade redbounty"
            )
        for version in range(current + 1, SCHEMA_VERSION + 1):
            script = MIGRATIONS[version - 1]
            try:
                self._conn.executescript(
                    f"BEGIN;\n{script}\nPRAGMA user_version = {version};\nCOMMIT;"
                )
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise StoreError(f"migration {version} failed: {exc}") from exc

    def _latest_stored(self) -> datetime | None:
        """The newest timestamp already in the file.

        Seeding the clock with it keeps new timestamps after every stored
        one even if the system clock stepped back since the last command.
        """
        row = self._conn.execute(
            "SELECT MAX(stamp) FROM ("
            " SELECT MAX(last_seen) AS stamp FROM assets"
            " UNION ALL SELECT MAX(gone_at) FROM assets"
            " UNION ALL SELECT MAX(started_at) FROM scans"
            " UNION ALL SELECT MAX(finished_at) FROM scans"
            " UNION ALL SELECT MAX(created_at) FROM findings)"
        ).fetchone()
        if row is None or row[0] is None:
            return None
        try:
            return datetime.fromisoformat(row[0])
        except ValueError:
            return None

    def now(self) -> str:
        """Current time as a stored timestamp, strictly later than the last one issued.

        Change detection orders sightings against run start times. System
        clocks can return the same value twice in a row (Windows ticks are
        coarse), so equal readings are nudged forward by a microsecond.
        """
        moment = self._clock()
        if self._last_issued is not None and moment <= self._last_issued:
            moment = self._last_issued + timedelta(microseconds=1)
        self._last_issued = moment
        return to_timestamp(moment)

    _now = now

    # -- programs ----------------------------------------------------------

    def add_program(
        self,
        name: str,
        scope_json: str,
        *,
        platform: str = "yeswehack",
        rate_limit: int = DEFAULT_RATE_LIMIT,
        concurrency: int = DEFAULT_CONCURRENCY,
    ) -> Program:
        name = name.strip()
        if not name:
            raise ValueError("program name must not be empty")
        if rate_limit < 1 or concurrency < 1:
            raise ValueError("rate_limit and concurrency must be >= 1")
        try:
            with self._conn:
                cursor = self._conn.execute(
                    "INSERT INTO programs (name, platform, scope_json, rate_limit,"
                    " concurrency, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (name, platform, scope_json, rate_limit, concurrency, self._now()),
                )
        except sqlite3.IntegrityError as exc:
            raise DuplicateError(f"program {name!r} already exists") from exc
        return self.get_program(_rowid(cursor))

    def get_program(self, ref: int | str) -> Program:
        """Look a program up by id (``int``) or by name (``str``, case-insensitive)."""
        column = "id" if isinstance(ref, int) else "name"
        row = self._conn.execute(f"SELECT * FROM programs WHERE {column} = ?", (ref,)).fetchone()
        if row is None:
            raise NotFoundError(f"no program {ref!r}")
        return Program(**dict(row))

    def list_programs(self) -> list[Program]:
        rows = self._conn.execute("SELECT * FROM programs ORDER BY name").fetchall()
        return [Program(**dict(row)) for row in rows]

    def update_program_scope(self, program_id: int, scope_json: str) -> Program:
        with self._conn:
            cursor = self._conn.execute(
                "UPDATE programs SET scope_json = ? WHERE id = ?", (scope_json, program_id)
            )
        if cursor.rowcount == 0:
            raise NotFoundError(f"no program {program_id!r}")
        return self.get_program(program_id)

    # -- assets ------------------------------------------------------------

    def upsert_asset(
        self,
        program_id: int,
        type: str,
        value: str,
        source: str,
        *,
        seen_at: datetime | None = None,
    ) -> tuple[Asset, bool]:
        """Record a sighting. Returns the asset and whether it is new.

        A re-sighting keeps ``first_seen``, advances ``last_seen`` and marks the
        asset active again. ``source`` keeps the tool that found it first.
        """
        _require(type, ASSET_TYPES, "asset type")
        stamp = to_timestamp(seen_at) if seen_at is not None else self._now()
        with self._conn:
            existing = self._conn.execute(
                "SELECT id FROM assets WHERE program_id = ? AND type = ? AND value = ?",
                (program_id, type, value),
            ).fetchone()
            if existing is None:
                try:
                    cursor = self._conn.execute(
                        "INSERT INTO assets (program_id, type, value, source, first_seen,"
                        " last_seen) VALUES (?, ?, ?, ?, ?, ?)",
                        (program_id, type, value, source, stamp, stamp),
                    )
                except sqlite3.IntegrityError as exc:
                    raise NotFoundError(f"no program {program_id!r}") from exc
                asset_id, created = _rowid(cursor), True
            else:
                asset_id, created = int(existing["id"]), False
                self._conn.execute(
                    "UPDATE assets SET last_seen = MAX(last_seen, ?), status = 'active',"
                    " gone_at = NULL"
                    " WHERE id = ?",
                    (stamp, asset_id),
                )
        return self.get_asset(asset_id), created

    def upsert_assets(
        self,
        program_id: int,
        type: str,
        values: Iterable[str],
        source: str,
    ) -> tuple[int, int]:
        """Record many sightings in one transaction. Returns ``(new, seen)``."""
        _require(type, ASSET_TYPES, "asset type")
        stamp = self._now()
        new = seen = 0
        try:
            with self._conn:
                for value in dict.fromkeys(values):
                    seen += 1
                    updated = self._conn.execute(
                        "UPDATE assets SET last_seen = MAX(last_seen, ?), status = 'active',"
                        " gone_at = NULL"
                        " WHERE program_id = ? AND type = ? AND value = ?",
                        (stamp, program_id, type, value),
                    )
                    if updated.rowcount == 0:
                        self._conn.execute(
                            "INSERT INTO assets (program_id, type, value, source,"
                            " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
                            (program_id, type, value, source, stamp, stamp),
                        )
                        new += 1
        except sqlite3.IntegrityError as exc:
            raise NotFoundError(f"no program {program_id!r}") from exc
        return new, seen

    def find_asset(self, program_id: int, type: str, value: str) -> Asset | None:
        row = self._conn.execute(
            "SELECT * FROM assets WHERE program_id = ? AND type = ? AND value = ?",
            (program_id, type, value),
        ).fetchone()
        return Asset(**dict(row)) if row is not None else None

    def mark_assets_gone(self, program_id: int, types: Sequence[str], not_seen_since: str) -> int:
        """Flag active assets of ``types`` last seen before ``not_seen_since``."""
        if not types:
            return 0
        for type in types:
            _require(type, ASSET_TYPES, "asset type")
        marks = ", ".join("?" for _ in types)
        with self._conn:
            cursor = self._conn.execute(
                f"UPDATE assets SET status = 'gone', gone_at = ? WHERE program_id = ?"
                f" AND status = 'active' AND last_seen < ? AND type IN ({marks})",
                (self._now(), program_id, not_seen_since, *types),
            )
        return cursor.rowcount

    def get_asset(self, asset_id: int) -> Asset:
        row = self._conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"no asset {asset_id!r}")
        return Asset(**dict(row))

    def list_assets(
        self,
        program_id: int,
        *,
        type: str | None = None,
        status: str | None = None,
        first_seen_since: str | None = None,
        first_seen_before: str | None = None,
        last_seen_since: str | None = None,
        last_seen_before: str | None = None,
        gone_since: str | None = None,
        gone_before: str | None = None,
    ) -> list[Asset]:
        """Assets for a program. ``*_since`` bounds are inclusive, ``*_before`` exclusive."""
        clauses: list[str] = ["program_id = ?"]
        params: list[Any] = [program_id]
        if type is not None:
            clauses.append("type = ?")
            params.append(_require(type, ASSET_TYPES, "asset type"))
        if status is not None:
            clauses.append("status = ?")
            params.append(_require(status, ASSET_STATUSES, "asset status"))
        for column, operator, bound in (
            ("first_seen", ">=", first_seen_since),
            ("first_seen", "<", first_seen_before),
            ("last_seen", ">=", last_seen_since),
            ("last_seen", "<", last_seen_before),
            ("gone_at", ">=", gone_since),
            ("gone_at", "<", gone_before),
        ):
            if bound is not None:
                clauses.append(f"{column} {operator} ?")
                params.append(bound)
        rows = self._conn.execute(
            f"SELECT * FROM assets WHERE {' AND '.join(clauses)} ORDER BY type, value",
            params,
        ).fetchall()
        return [Asset(**dict(row)) for row in rows]

    # -- scans -------------------------------------------------------------

    def start_scan(self, program_id: int, tool: str, *, raw_path: str | None = None) -> Scan:
        try:
            with self._conn:
                cursor = self._conn.execute(
                    "INSERT INTO scans (program_id, tool, started_at, raw_path)"
                    " VALUES (?, ?, ?, ?)",
                    (program_id, tool, self._now(), raw_path),
                )
        except sqlite3.IntegrityError as exc:
            raise NotFoundError(f"no program {program_id!r}") from exc
        return self.get_scan(_rowid(cursor))

    def finish_scan(self, scan_id: int, status: str, *, raw_path: str | None = None) -> Scan:
        _require(status, SCAN_STATUSES, "scan status")
        with self._conn:
            cursor = self._conn.execute(
                "UPDATE scans SET status = ?, finished_at = ?,"
                " raw_path = COALESCE(?, raw_path) WHERE id = ?",
                (status, self._now(), raw_path, scan_id),
            )
        if cursor.rowcount == 0:
            raise NotFoundError(f"no scan {scan_id!r}")
        return self.get_scan(scan_id)

    def fail_unfinished_scans(self, program_id: int) -> int:
        """Close scans a killed process left in ``running``. Returns how many."""
        with self._conn:
            cursor = self._conn.execute(
                "UPDATE scans SET status = 'failed', finished_at = ?"
                " WHERE program_id = ? AND status = 'running'",
                (self._now(), program_id),
            )
        return cursor.rowcount

    def get_scan(self, scan_id: int) -> Scan:
        row = self._conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"no scan {scan_id!r}")
        return Scan(**dict(row))

    def list_scans(self, program_id: int, *, tool: str | None = None) -> list[Scan]:
        """Scans for a program, newest first."""
        clauses: list[str] = ["program_id = ?"]
        params: list[Any] = [program_id]
        if tool is not None:
            clauses.append("tool = ?")
            params.append(tool)
        rows = self._conn.execute(
            f"SELECT * FROM scans WHERE {' AND '.join(clauses)} ORDER BY started_at DESC, id DESC",
            params,
        ).fetchall()
        return [Scan(**dict(row)) for row in rows]

    # -- findings ----------------------------------------------------------

    def add_finding(
        self,
        program_id: int,
        title: str,
        *,
        severity: str = "info",
        asset_id: int | None = None,
        cwe: str | None = None,
        status: str = "idea",
        notes: str = "",
        dedup_key: str | None = None,
    ) -> Finding:
        if not title.strip():
            raise ValueError("finding title must not be empty")
        _require(severity, SEVERITIES, "severity")
        _require(status, FINDING_STATUSES, "finding status")
        try:
            with self._conn:
                cursor = self._conn.execute(
                    "INSERT INTO findings (program_id, asset_id, title, severity, cwe,"
                    " status, notes, created_at, dedup_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        program_id,
                        asset_id,
                        title.strip(),
                        severity,
                        cwe,
                        status,
                        notes,
                        self._now(),
                        dedup_key,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            if "dedup" in str(exc):
                raise DuplicateError(f"a finding with key {dedup_key!r} already exists") from exc
            raise NotFoundError("unknown program or asset for finding") from exc
        return self.get_finding(_rowid(cursor))

    def update_finding(
        self,
        finding_id: int,
        *,
        title: str | None = None,
        severity: str | None = None,
        cwe: str | None = None,
        status: str | None = None,
        notes: str | None = None,
    ) -> Finding:
        changes: dict[str, Any] = {}
        if title is not None:
            if not title.strip():
                raise ValueError("finding title must not be empty")
            changes["title"] = title.strip()
        if severity is not None:
            changes["severity"] = _require(severity, SEVERITIES, "severity")
        if cwe is not None:
            changes["cwe"] = cwe
        if status is not None:
            changes["status"] = _require(status, FINDING_STATUSES, "finding status")
        if notes is not None:
            changes["notes"] = notes
        if changes:
            # Column names come from the fixed keys above, never from input.
            assignments = ", ".join(f"{column} = ?" for column in changes)
            with self._conn:
                cursor = self._conn.execute(
                    f"UPDATE findings SET {assignments} WHERE id = ?",
                    (*changes.values(), finding_id),
                )
            if cursor.rowcount == 0:
                raise NotFoundError(f"no finding {finding_id!r}")
        return self.get_finding(finding_id)

    def find_finding(self, program_id: int, title: str) -> Finding | None:
        """Oldest finding with exactly this title, if any (used to de-duplicate)."""
        row = self._conn.execute(
            "SELECT * FROM findings WHERE program_id = ? AND title = ? ORDER BY id LIMIT 1",
            (program_id, title),
        ).fetchone()
        return Finding(**dict(row)) if row is not None else None

    def find_finding_by_key(self, program_id: int, dedup_key: str) -> Finding | None:
        """The finding filed for this scanner hit, whatever its title is now."""
        row = self._conn.execute(
            "SELECT * FROM findings WHERE program_id = ? AND dedup_key = ?",
            (program_id, dedup_key),
        ).fetchone()
        return Finding(**dict(row)) if row is not None else None

    def get_finding(self, finding_id: int) -> Finding:
        row = self._conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"no finding {finding_id!r}")
        return Finding(**dict(row))

    def list_findings(
        self,
        program_id: int | None = None,
        *,
        status: str | None = None,
        severity: str | None = None,
    ) -> list[Finding]:
        clauses: list[str] = []
        params: list[Any] = []
        if program_id is not None:
            clauses.append("program_id = ?")
            params.append(program_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(_require(status, FINDING_STATUSES, "finding status"))
        if severity is not None:
            clauses.append("severity = ?")
            params.append(_require(severity, SEVERITIES, "severity"))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(f"SELECT * FROM findings{where} ORDER BY id", params).fetchall()
        return [Finding(**dict(row)) for row in rows]

    # -- triage runs -------------------------------------------------------

    def add_triage_run(self, program_id: int, input_summary: str, model_output: str) -> TriageRun:
        try:
            with self._conn:
                cursor = self._conn.execute(
                    "INSERT INTO triage_runs (program_id, input_summary, model_output,"
                    " created_at) VALUES (?, ?, ?, ?)",
                    (program_id, input_summary, model_output, self._now()),
                )
        except sqlite3.IntegrityError as exc:
            raise NotFoundError(f"no program {program_id!r}") from exc
        row = self._conn.execute(
            "SELECT * FROM triage_runs WHERE id = ?", (_rowid(cursor),)
        ).fetchone()
        return TriageRun(**dict(row))


def _rowid(cursor: sqlite3.Cursor) -> int:
    rowid = cursor.lastrowid
    if rowid is None:
        raise StoreError("insert did not produce a row id")
    return rowid
