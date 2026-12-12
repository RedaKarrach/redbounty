"""Typer CLI (`rp`).

Exit codes: 0 success, 1 error, 2 usage error (Typer), 3 scope refusal.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from reconpilot import __version__, config
from reconpilot.logs import configure_logging
from reconpilot.scope import (
    Scope,
    ScopeGate,
    ScopeParseError,
    ScopeViolation,
    load_gate,
    parse_scope_text,
)
from reconpilot.store import (
    DEFAULT_CONCURRENCY,
    DEFAULT_RATE_LIMIT,
    DuplicateError,
    NotFoundError,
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
app.add_typer(program_app, name="program")
app.add_typer(scope_app, name="scope")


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


def _load_scope_gate(ctx: typer.Context, program: str) -> ScopeGate:
    with _open_store(ctx) as store:
        try:
            return load_gate(store, program)
        except NotFoundError as exc:
            _fail(str(exc))
        except ScopeParseError as exc:
            _fail(f"stored scope for {program!r} is unusable: {exc}")


@scope_app.command("show")
def scope_show(
    ctx: typer.Context,
    program: Annotated[str, typer.Argument(help="Program name.")],
) -> None:
    """Print a program's scope rules."""
    scope: Scope = _load_scope_gate(ctx, program).scope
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
    gate = _load_scope_gate(ctx, program)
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
