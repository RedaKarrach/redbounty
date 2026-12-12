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


# -- demo and diff ---------------------------------------------------------


def test_demo_then_diff_shows_new_assets(home: Path) -> None:
    seeded = runner.invoke(app, ["demo"])
    assert seeded.exit_code == 0, seeded.output
    assert "no network activity" in seeded.output

    result = runner.invoke(app, ["diff", "demo"])
    assert result.exit_code == 0, result.output
    assert "NEW: 10" in result.output
    assert "+ staging.example.com  [subfinder]" in result.output
    assert "+ https://staging.example.com/debug?token  [katana]" in result.output
    assert "www.example.com" not in result.output  # known since the first scan
    assert "admin.example.com" not in result.output

    only = runner.invoke(app, ["diff", "demo", "--type", "subdomain"])
    assert "NEW: 1 (type subdomain)" in only.output
    assert "https://" not in only.output

    again = runner.invoke(app, ["demo"])
    assert again.exit_code == 1 and "already exists" in again.output


def test_diff_before_any_run_is_a_clean_error(program: str) -> None:
    result = runner.invoke(app, ["diff", program])
    assert result.exit_code == 1
    assert "no finished recon run" in result.output
    assert runner.invoke(app, ["diff", "nope"]).exit_code == 1
    assert runner.invoke(app, ["diff", program, "--type", "exploit"]).exit_code == 1


# -- findings --------------------------------------------------------------


def test_finding_add_update_list_show(program: str) -> None:
    added = runner.invoke(
        app, ["finding", "add", program, "--title", "IDOR on orders", "--severity", "high",
              "--cwe", "639", "--note", "sequential ids"],
    )
    assert added.exit_code == 0, added.output
    assert "added finding #1 [idea, high]" in added.output

    early = runner.invoke(app, ["finding", "update", "1", "--status", "reported"])
    assert early.exit_code == 1 and "cannot move a finding" in early.output

    for status in ("testing", "confirmed"):
        moved = runner.invoke(app, ["finding", "update", "1", "--status", status])
        assert moved.exit_code == 0, moved.output

    listed = runner.invoke(app, ["finding", "list", program, "--status", "confirmed"])
    assert "IDOR on orders" in listed.output and "CWE-639" in listed.output
    assert "no findings match" in runner.invoke(app, ["finding", "list", "--status", "idea"]).output

    shown = runner.invoke(app, ["finding", "show", "1"])
    assert "status:   confirmed" in shown.output
    assert "sequential ids" in shown.output and "status: testing -> confirmed" in shown.output


def test_finding_commands_reject_bad_input(program: str) -> None:
    assert runner.invoke(app, ["finding", "add", program, "--title", "x", "--severity", "wow"]).exit_code == 1
    assert runner.invoke(app, ["finding", "add", "nope", "--title", "x"]).exit_code == 1
    assert runner.invoke(app, ["finding", "update", "99", "--status", "testing"]).exit_code == 1
    assert runner.invoke(app, ["finding", "update", "1"]).exit_code == 1
    assert runner.invoke(app, ["finding", "list", "--status", "pwned"]).exit_code == 1
    assert runner.invoke(app, ["finding", "show", "99"]).exit_code == 1


# -- recon run -------------------------------------------------------------


class _NeverRun:
    """Stands in for the subprocess runner; any use is a test failure."""

    def __init__(self, paths: object) -> None:
        self.paths = paths

    def run(self, tool: str, argv: object, **_: object) -> None:
        raise AssertionError(f"{tool} must not be started")


def _tools_present(monkeypatch: pytest.MonkeyPatch) -> None:
    from reconpilot import cli
    from reconpilot.recon import ToolStatus

    monkeypatch.setattr(
        cli, "detect_tools", lambda names: [ToolStatus(n, f"/bin/{n}", True) for n in names]
    )


def test_recon_run_reports_missing_tools_cleanly(
    program: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reconpilot import cli
    from reconpilot.recon import ToolStatus

    monkeypatch.setattr(
        cli, "detect_tools",
        lambda names: [ToolStatus(n, None, False, "not found on PATH") for n in names],
    )
    monkeypatch.setattr(cli, "SubprocessRunner", _NeverRun)
    result = runner.invoke(app, ["recon", "run", program])
    assert result.exit_code == 1
    assert "error: nuclei not found on PATH" in result.output
    assert "Traceback" not in result.output


def test_recon_run_refuses_out_of_scope_target_before_starting_anything(
    program: str, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reconpilot import cli

    _tools_present(monkeypatch)
    monkeypatch.setattr(cli, "SubprocessRunner", _NeverRun)
    result = runner.invoke(app, ["recon", "run", program, "--target", "admin.example.com"])
    assert result.exit_code == EXIT_SCOPE_REFUSED
    assert "REFUSED" in result.output and "admin.example.com" in result.output
    log = (home / "reconpilot.log").read_text(encoding="utf-8")
    assert '"event": "scope.refused"' in log


def test_recon_run_end_to_end_with_canned_tools(
    program: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from reconpilot import cli
    from reconpilot.recon import CannedRunner

    _tools_present(monkeypatch)
    canned = CannedRunner({
        "subfinder": "api.example.com\nadmin.example.com\n",
        "httpx": '{"url": "https://api.example.com"}\n',
        "katana": "https://api.example.com/v1/users?id=1\n",
    })
    monkeypatch.setattr(cli, "SubprocessRunner", lambda paths: canned)
    result = runner.invoke(app, ["recon", "run", program])
    assert result.exit_code == 0, result.output
    assert "1 refused (out of scope)" in result.output
    assert "next: rp diff acme" in result.output
    assert "+ https://api.example.com/v1/users?id" in runner.invoke(app, ["diff", program]).output


@pytest.mark.parametrize(
    "args", [["--severity", "unknown"], ["--tools", "nmap"], ["--depth", "9"]]
)
def test_recon_run_validates_options(program: str, args: list[str]) -> None:
    result = runner.invoke(app, ["recon", "run", program, *args])
    assert result.exit_code in (1, 2)
    assert "Traceback" not in result.output
