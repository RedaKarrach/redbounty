from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from typing import Any
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from reconpilot import config
from reconpilot.cli import EXIT_SCOPE_REFUSED, app
from reconpilot.logs import ROOT_LOGGER, configure_logging

runner = CliRunner()

SCOPE_FILE = "*.example.com\n!admin.example.com\n"


@pytest.fixture()
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv(config.HOME_ENV, str(tmp_path / "home"))
    monkeypatch.delenv(config.DB_ENV, raising=False)
    yield tmp_path / "home"
    configure_logging(None)  # release the log file handle
    logging.getLogger(ROOT_LOGGER).propagate = True


@pytest.fixture()
def program(home: Path, tmp_path: Path) -> str:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(SCOPE_FILE, encoding="utf-8")
    result = runner.invoke(app, ["program", "add", "--name", "acme", "--scope-file", str(scope_file)])
    assert result.exit_code == 0, result.output
    return "acme"


def test_program_add_and_list(program: str) -> None:
    result = runner.invoke(app, ["program", "list"])
    assert result.exit_code == 0
    assert "acme" in result.output


def test_program_add_rejects_a_bad_scope_file(home: Path, tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("*.com\n", encoding="utf-8")
    result = runner.invoke(app, ["program", "add", "--name", "acme", "--scope-file", str(scope_file)])
    assert result.exit_code == 1
    assert "line 1" in result.output
    assert "acme" not in runner.invoke(app, ["program", "list"]).output


def test_scope_check_allows_in_scope_target(program: str) -> None:
    result = runner.invoke(app, ["scope", "check", program, "https://api.example.com/login"])
    assert result.exit_code == 0
    assert "ALLOW   api.example.com" in result.output


@pytest.mark.parametrize("target", ["admin.example.com", "evil.test", "example.com"])
def test_scope_check_refuses_with_nonzero_exit_and_audit_log(
    program: str, home: Path, target: str
) -> None:
    result = runner.invoke(app, ["scope", "check", program, "api.example.com", target])
    assert result.exit_code == EXIT_SCOPE_REFUSED
    assert f"REFUSE  {target}" in result.output

    records = [
        json.loads(line)
        for line in (home / "reconpilot.log").read_text(encoding="utf-8").splitlines()
    ]
    refusals = [r for r in records if r["event"] == "scope.refused"]
    assert len(refusals) == 1
    assert refusals[0]["program"] == "acme"
    assert refusals[0]["target"] == target


def test_scope_check_unknown_program(home: Path) -> None:
    result = runner.invoke(app, ["scope", "check", "nope", "api.example.com"])
    assert result.exit_code == 1


def _walk(command: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[str, Any]]:
    """Yield (command path, parameter) for every command in the CLI tree."""
    for param in command.params:
        yield " ".join(path), param
    for name, sub in getattr(command, "commands", {}).items():
        yield from _walk(sub, (*path, name))


def test_no_command_exposes_a_scope_bypass_flag() -> None:
    """Hard rule 1: no flag may bypass the scope gate."""
    banned = ("force", "skip", "bypass", "ignore", "no-scope", "unsafe", "yolo", "override")
    params = list(_walk(typer.main.get_command(app)))
    assert any(path == "scope check" for path, _ in params)  # the walk reaches subcommands
    for path, param in params:
        names = [*param.opts, *param.secondary_opts, param.name or ""]
        for name in names:
            assert not any(word in name.lower() for word in banned), (path, name)
