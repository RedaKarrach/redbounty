"""Typer CLI (`rp`).

Exit codes: 0 success, 1 error, 2 usage error (Typer), 3 scope refusal.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from reconpilot import __version__, config, findings
from reconpilot.demo import DEMO_PROGRAM, DemoExists, seed_demo
from reconpilot.diff import DiffError, DiffResult, diff_run
from reconpilot.logs import configure_logging
from reconpilot.recon import (
    SAFE_SEVERITIES,
    TOOLS,
    ReconError,
    ReconOptions,
    ReconPipeline,
    RunReport,
    SubprocessRunner,
    detect_tools,
)
from reconpilot.scope import (
    Scope,
    ScopeGate,
    ScopeParseError,
    ScopeViolation,
    load_gate,
    parse_scope_text,
)
from reconpilot.store import (
    ASSET_TYPES,
    DEFAULT_CONCURRENCY,
    DEFAULT_RATE_LIMIT,
    DuplicateError,
    Finding,
    NotFoundError,
    Program,
    Store,
)

EXIT_ERROR = 1
EXIT_SCOPE_REFUSED = 3

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Scope-gated recon and finding tracking for authorized bug-bounty programs.",
)
program_app = typer.Typer(no_args_is_help=True, help="Manage programs.")
scope_app = typer.Typer(no_args_is_help=True, help="Inspect and test a program's scope.")
recon_app = typer.Typer(no_args_is_help=True, help="Run recon on a program's in-scope assets.")
finding_app = typer.Typer(no_args_is_help=True, help="Track findings.")
app.add_typer(program_app, name="program")
app.add_typer(scope_app, name="scope")
app.add_typer(recon_app, name="recon")
app.add_typer(finding_app, name="finding")


@dataclass(frozen=True, slots=True)
class AppState:
    db_path: Path


def _fail(message: str, code: int = EXIT_ERROR) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _open_store(ctx: typer.Context) -> Store:
    state = ctx.obj
    if not isinstance(state, AppState):
        _fail("internal error: CLI state not initialised")
    return Store(state.db_path)


def _program(store: Store, name: str) -> Program:
    try:
        return store.get_program(name)
    except NotFoundError as exc:
        _fail(f"{exc}; see: rp program list")


def _when(timestamp: str) -> str:
    return f"{timestamp[:16].replace('T', ' ')} UTC"


def _version(value: bool) -> None:
    if value:
        typer.echo(f"reconpilot {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    db: Annotated[
        Path | None,
        typer.Option("--db", envvar=config.DB_ENV, help="Database file to use."),
    ] = None,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Also write structured logs to stderr.")
    ] = False,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    configure_logging(config.log_path(), verbose=verbose)
    ctx.obj = AppState(db_path=db if db is not None else config.default_db_path())


@app.command("doctor")
def doctor() -> None:
    """Check that the external recon tools are installed."""
    statuses = detect_tools()
    for status in statuses:
        state = "ok" if status.ok else "MISSING" if status.path is None else "WRONG"
        where = status.path or "-"
        typer.echo(f"{status.name:<10} {state:<8} {where}  {status.detail}".rstrip())
    if not all(status.ok for status in statuses):
        raise typer.Exit(EXIT_ERROR)


# -- program ---------------------------------------------------------------


@program_app.command("add")
def program_add(
    ctx: typer.Context,
    name: Annotated[str, typer.Option("--name", help="Program name.")],
    scope_file: Annotated[
        Path,
        typer.Option(
            "--scope-file", exists=True, dir_okay=False, readable=True,
            help="Scope definition: one host, *.wildcard, IP or CIDR per line; "
                 "prefix out-of-scope entries with '!'.",
        ),
    ],
    platform: Annotated[str, typer.Option("--platform")] = "yeswehack",
    rate_limit: Annotated[
        int, typer.Option("--rate-limit", min=1, help="Max requests per second.")
    ] = DEFAULT_RATE_LIMIT,
    concurrency: Annotated[
        int, typer.Option("--concurrency", min=1, help="Max concurrent connections.")
    ] = DEFAULT_CONCURRENCY,
) -> None:
    """Register a program and its scope."""
    try:
        scope = parse_scope_text(scope_file.read_text(encoding="utf-8"))
    except ScopeParseError as exc:
        _fail(f"{scope_file}: invalid scope\n{exc}")
    except (OSError, UnicodeDecodeError) as exc:
        _fail(f"cannot read {scope_file}: {exc}")
    with _open_store(ctx) as store:
        try:
            program = store.add_program(
                name, scope.to_json(),
                platform=platform, rate_limit=rate_limit, concurrency=concurrency,
            )
        except (DuplicateError, ValueError) as exc:
            _fail(str(exc))
    typer.echo(
        f"added program {program.name!r} (id {program.id}, {program.platform}): "
        f"{len(scope.in_scope)} in-scope, {len(scope.out_of_scope)} out-of-scope rules; "
        f"{program.rate_limit} req/s, concurrency {program.concurrency}"
    )


@program_app.command("list")
def program_list(ctx: typer.Context) -> None:
    """List registered programs."""
    with _open_store(ctx) as store:
        programs = store.list_programs()
    if not programs:
        typer.echo("no programs; add one with: rp program add --name X --scope-file scope.txt")
        return
    for program in programs:
        typer.echo(
            f"{program.id:>3}  {program.name}  [{program.platform}]  "
            f"{program.rate_limit} req/s, concurrency {program.concurrency}"
        )


# -- scope -----------------------------------------------------------------


def _gate(store: Store, program: str) -> ScopeGate:
    try:
        return load_gate(store, program)
    except NotFoundError as exc:
        _fail(f"{exc}; see: rp program list")
    except ScopeParseError as exc:
        _fail(f"stored scope for {program!r} is unusable: {exc}")


@scope_app.command("show")
def scope_show(
    ctx: typer.Context,
    program: Annotated[str, typer.Argument(help="Program name.")],
) -> None:
    """Print a program's scope rules."""
    with _open_store(ctx) as store:
        scope: Scope = _gate(store, program).scope
    typer.echo("in scope:")
    for rule in scope.in_scope:
        typer.echo(f"  {rule}")
    typer.echo("out of scope:")
    for rule in scope.out_of_scope:
        typer.echo(f"  {rule}")
    if not scope.out_of_scope:
        typer.echo("  (none)")


@scope_app.command("check")
def scope_check(
    ctx: typer.Context,
    program: Annotated[str, typer.Argument(help="Program name.")],
    targets: Annotated[list[str], typer.Argument(help="Hosts or URLs to test.")],
) -> None:
    """Run targets through the scope gate. Exits 3 if any target is refused.

    This is the same gate every active command uses; it sends no traffic.
    """
    with _open_store(ctx) as store:
        gate = _gate(store, program)
    refused = 0
    for target in targets:
        try:
            cleared = gate.enforce(target)
        except ScopeViolation as exc:
            refused += 1
            typer.echo(f"REFUSE  {target}  ({exc.decision.reason})", err=True)
        else:
            typer.echo(f"ALLOW   {cleared.host}  (rule {cleared.rule})")
    if refused:
        typer.echo(f"{refused} of {len(targets)} target(s) refused", err=True)
        raise typer.Exit(EXIT_SCOPE_REFUSED)


# -- recon -----------------------------------------------------------------


def _csv(value: str) -> tuple[str, ...]:
    return tuple(part.strip().lower() for part in value.split(",") if part.strip())


def _print_run(report: RunReport) -> None:
    typer.echo(f"run #{report.run_id} for {report.program}: {report.status}")
    for stage in report.stages:
        if stage.status == "skipped":
            summary = stage.detail
        elif stage.tool == "nuclei":
            summary = f"hits: {stage.seen}, new findings: {stage.new}"
        else:
            summary = f"{stage.seen} seen, {stage.new} new"
        if stage.refused and stage.tool == "subfinder":
            summary += f", {stage.refused} refused (out of scope)"
        elif stage.refused:
            summary += f", {stage.refused} dropped (not a cleared host)"
        if stage.status == "failed":
            summary += f"  [{stage.detail}]"
        typer.echo(f"  {stage.tool:<10} {stage.status:<10} {summary}")
    typer.echo(
        f"new assets: {report.new_assets}   new findings: {report.new_findings}   "
        f"no longer seen: {report.gone}"
    )
    typer.echo(f"raw output: {report.raw_dir}")


@recon_app.command("run")
def recon_run(
    ctx: typer.Context,
    program: Annotated[str, typer.Argument(help="Program name.")],
    tools: Annotated[
        str, typer.Option("--tools", help="Comma-separated stages to run.")
    ] = ",".join(TOOLS),
    target: Annotated[
        list[str] | None,
        typer.Option(
            "--target",
            help="Limit the run to this in-scope host (repeatable). "
                 "A host outside scope aborts the run.",
        ),
    ] = None,
    severity: Annotated[
        str, typer.Option("--severity", help="Comma-separated nuclei severities.")
    ] = ",".join(SAFE_SEVERITIES),
    depth: Annotated[int, typer.Option("--depth", min=1, max=5, help="katana crawl depth.")] = 2,
    timeout: Annotated[
        int, typer.Option("--timeout", min=1, help="Seconds allowed per tool invocation.")
    ] = 1800,
) -> None:
    """Run the pipeline: subfinder, httpx, katana, gau, nuclei.

    Every host is checked against the program's scope before any tool runs.
    Rate limit and concurrency come from the program.
    """
    try:
        options = ReconOptions(
            tools=_csv(tools), severities=_csv(severity), crawl_depth=depth,
            timeout=float(timeout), targets=tuple(target or ()),
        )
    except ValueError as exc:
        _fail(str(exc))

    statuses = detect_tools(options.tools)
    unusable = [status for status in statuses if not status.ok]
    if unusable:
        for status in unusable:
            typer.echo(f"error: {status.name} {status.detail}", err=True)
        _fail("required tools are unavailable; install them or narrow --tools. See: rp doctor")
    runner = SubprocessRunner({s.name: s.path for s in statuses if s.path is not None})

    with _open_store(ctx) as store:
        record = _program(store, program)
        gate = _gate(store, program)
        pipeline = ReconPipeline(store, record, gate, runner, config.home_dir() / "raw", options)
        try:
            report = pipeline.run()
        except ScopeViolation as exc:
            typer.echo(f"REFUSED: {exc}", err=True)
            raise typer.Exit(EXIT_SCOPE_REFUSED) from exc
        except ReconError as exc:
            _fail(str(exc))
    _print_run(report)
    if report.status != "completed":
        raise typer.Exit(EXIT_ERROR)
    typer.echo(f"next: rp diff {record.name}")


# -- diff ------------------------------------------------------------------


def _print_diff(program: str, result: DiffResult, only: str | None, show_gone: bool) -> None:
    run = result.run
    if result.previous is None:
        typer.echo(f"{program}: run #{run.id} ({_when(run.started_at)}) is the first run (baseline)")
    else:
        typer.echo(
            f"{program}: run #{run.id} ({_when(run.started_at)}) "
            f"vs run #{result.previous.id} ({_when(result.previous.started_at)})"
        )
    if run.status != "completed":
        typer.echo("note: this run had failed stages; the picture may be incomplete")

    shown = {kind: assets for kind, assets in result.new.items() if only in (None, kind)}
    count = sum(len(assets) for assets in shown.values())
    typer.echo(f"NEW: {count}" + (f" (type {only})" if only else ""))
    for kind, assets in shown.items():
        typer.echo(f"\n{kind} ({len(assets)})")
        for asset in assets:
            typer.echo(f"  + {asset.value}  [{asset.source}]")

    if result.gone_count:
        typer.echo(f"\nno longer seen: {result.gone_count}" + ("" if show_gone else "  (--gone to list)"))
        if show_gone:
            for kind, assets in result.gone.items():
                for asset in assets:
                    typer.echo(f"  - {kind}  {asset.value}")
    typer.echo(f"\n{result.total_assets} assets tracked in total")


@app.command("diff")
def diff_command(
    ctx: typer.Context,
    program: Annotated[str, typer.Argument(help="Program name.")],
    run: Annotated[
        int | None, typer.Option("--run", help="Run id to diff (default: latest).")
    ] = None,
    type_: Annotated[
        str | None, typer.Option("--type", help=f"Only this type: {', '.join(ASSET_TYPES)}.")
    ] = None,
    gone: Annotated[bool, typer.Option("--gone", help="List assets no longer seen.")] = False,
) -> None:
    """Show assets and endpoints that are new since the previous run."""
    if type_ is not None and type_ not in ASSET_TYPES:
        _fail(f"unknown asset type {type_!r}; expected one of {', '.join(ASSET_TYPES)}")
    with _open_store(ctx) as store:
        record = _program(store, program)
        try:
            result = diff_run(store, record.id, run)
        except DiffError as exc:
            _fail(f"{exc}; run: rp recon run {record.name}")
    _print_diff(record.name, result, type_, gone)


# -- findings --------------------------------------------------------------


def _print_finding_row(finding: Finding, program: str) -> None:
    cwe = finding.cwe or "-"
    typer.echo(
        f"{finding.id:>4}  {finding.status:<9} {finding.severity:<8} {cwe:<8} "
        f"{program:<12} {finding.title}"
    )


@finding_app.command("add")
def finding_add(
    ctx: typer.Context,
    program: Annotated[str, typer.Argument(help="Program name.")],
    title: Annotated[str, typer.Option("--title", help="Short description.")],
    severity: Annotated[str, typer.Option("--severity")] = "info",
    cwe: Annotated[str | None, typer.Option("--cwe", help="e.g. CWE-79 or 79.")] = None,
    asset: Annotated[int | None, typer.Option("--asset", help="Related asset id.")] = None,
    note: Annotated[str | None, typer.Option("--note", help="First note.")] = None,
) -> None:
    """Record a finding. It starts in status 'idea'."""
    with _open_store(ctx) as store:
        record = _program(store, program)
        try:
            finding = findings.add_finding(
                store, record.id, title, severity=severity, cwe=cwe, asset_id=asset, note=note
            )
        except (ValueError, findings.FindingError) as exc:
            _fail(str(exc))
    typer.echo(f"added finding #{finding.id} [{finding.status}, {finding.severity}] {finding.title}")


@finding_app.command("update")
def finding_update(
    ctx: typer.Context,
    finding_id: Annotated[int, typer.Argument(help="Finding id.")],
    status: Annotated[
        str | None,
        typer.Option("--status", help="idea, testing, confirmed, reported, duplicate, invalid."),
    ] = None,
    severity: Annotated[str | None, typer.Option("--severity")] = None,
    title: Annotated[str | None, typer.Option("--title")] = None,
    cwe: Annotated[str | None, typer.Option("--cwe")] = None,
    note: Annotated[str | None, typer.Option("--note", help="Append a dated note.")] = None,
) -> None:
    """Change a finding's status or details. Notes are appended."""
    if all(value is None for value in (status, severity, title, cwe, note)):
        _fail("nothing to update; pass at least one of --status/--severity/--title/--cwe/--note")
    with _open_store(ctx) as store:
        try:
            finding = findings.update_finding(
                store, finding_id,
                status=status, severity=severity, title=title, cwe=cwe, note=note,
            )
        except (ValueError, NotFoundError, findings.FindingError) as exc:
            _fail(str(exc))
    typer.echo(
        f"finding #{finding.id} is now [{finding.status}, {finding.severity}] {finding.title}"
    )


@finding_app.command("list")
def finding_list(
    ctx: typer.Context,
    program: Annotated[str | None, typer.Argument(help="Program name (default: all).")] = None,
    status: Annotated[str | None, typer.Option("--status")] = None,
    severity: Annotated[str | None, typer.Option("--severity")] = None,
) -> None:
    """List findings, optionally filtered."""
    with _open_store(ctx) as store:
        program_id = _program(store, program).id if program is not None else None
        names = {p.id: p.name for p in store.list_programs()}
        try:
            rows = store.list_findings(program_id, status=status, severity=severity)
        except ValueError as exc:
            _fail(str(exc))
    if not rows:
        typer.echo("no findings match")
        return
    typer.echo(f"{'id':>4}  {'status':<9} {'severity':<8} {'cwe':<8} {'program':<12} title")
    for finding in rows:
        _print_finding_row(finding, names.get(finding.program_id, "?"))


@finding_app.command("show")
def finding_show(
    ctx: typer.Context,
    finding_id: Annotated[int, typer.Argument(help="Finding id.")],
) -> None:
    """Show one finding with its notes."""
    with _open_store(ctx) as store:
        try:
            finding = store.get_finding(finding_id)
        except NotFoundError as exc:
            _fail(str(exc))
        program = store.get_program(finding.program_id).name
        asset = store.get_asset(finding.asset_id).value if finding.asset_id is not None else "-"
    typer.echo(f"finding #{finding.id}: {finding.title}")
    typer.echo(f"program:  {program}")
    typer.echo(f"status:   {finding.status}")
    typer.echo(f"severity: {finding.severity}")
    typer.echo(f"cwe:      {finding.cwe or '-'}")
    typer.echo(f"asset:    {asset}")
    typer.echo(f"created:  {_when(finding.created_at)}")
    typer.echo("notes:")
    for line in (finding.notes or "(none)").splitlines():
        typer.echo(f"  {line}")


# -- demo ------------------------------------------------------------------


@app.command("demo")
def demo(ctx: typer.Context) -> None:
    """Seed a sample program with two mocked scans. Starts no tool, sends no traffic."""
    with _open_store(ctx) as store:
        try:
            reports = seed_demo(store, config.home_dir() / "raw")
        except DemoExists as exc:
            _fail(f"{exc}; try: rp diff {DEMO_PROGRAM}")
    typer.echo(f"seeded program {DEMO_PROGRAM!r} from canned tool output (no network activity)\n")
    for report in reports:
        _print_run(report)
        typer.echo("")
    typer.echo(f"next: rp diff {DEMO_PROGRAM}")
