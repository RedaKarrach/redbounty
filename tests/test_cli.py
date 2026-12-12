from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from redbounty import config
from redbounty.cli import EXIT_SCOPE_REFUSED, app
from redbounty.logs import ROOT_LOGGER, configure_logging

runner = CliRunner()

SCOPE_FILE = "*.example.com\n!admin.example.com\n"


@pytest.fixture()
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv(config.HOME_ENV, str(tmp_path / "home"))
    monkeypatch.delenv(config.DB_ENV, raising=False)
    yield tmp_path / "home"
    configure_logging(None)  # release the log file handle
    logging.getLogger(ROOT_LOGGER).propagate = True


@pytest.fixture(autouse=True)
def _no_real_tool_configs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's own ~/.config/<tool>/config.yaml out of the tests."""
    from redbounty import cli

    monkeypatch.setattr(cli, "risky_tool_settings", lambda tools: [])


@pytest.fixture()
def program(home: Path, tmp_path: Path) -> str:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(SCOPE_FILE, encoding="utf-8")
    result = runner.invoke(
        app, ["program", "add", "--name", "acme", "--scope-file", str(scope_file)]
    )
    assert result.exit_code == 0, result.output
    return "acme"


def test_program_add_and_list(program: str) -> None:
    result = runner.invoke(app, ["program", "list"])
    assert result.exit_code == 0
    assert "acme" in result.output


def test_program_add_rejects_a_bad_scope_file(home: Path, tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("*.com\n", encoding="utf-8")
    result = runner.invoke(
        app, ["program", "add", "--name", "acme", "--scope-file", str(scope_file)]
    )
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
        for line in (home / "redbounty.log").read_text(encoding="utf-8").splitlines()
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
        app,
        [
            "finding",
            "add",
            program,
            "--title",
            "IDOR on orders",
            "--severity",
            "high",
            "--cwe",
            "639",
            "--note",
            "sequential ids",
        ],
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
    assert (
        runner.invoke(
            app, ["finding", "add", program, "--title", "x", "--severity", "wow"]
        ).exit_code
        == 1
    )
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
    from redbounty import cli
    from redbounty.recon import ToolStatus

    monkeypatch.setattr(
        cli, "detect_tools", lambda names: [ToolStatus(n, f"/bin/{n}", True) for n in names]
    )


def test_recon_run_reports_missing_tools_cleanly(
    program: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from redbounty import cli
    from redbounty.recon import ToolStatus

    monkeypatch.setattr(
        cli,
        "detect_tools",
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
    from redbounty import cli

    _tools_present(monkeypatch)
    monkeypatch.setattr(cli, "SubprocessRunner", _NeverRun)
    result = runner.invoke(app, ["recon", "run", program, "--target", "admin.example.com"])
    assert result.exit_code == EXIT_SCOPE_REFUSED
    assert "REFUSED" in result.output and "admin.example.com" in result.output
    log = (home / "redbounty.log").read_text(encoding="utf-8")
    assert '"event": "scope.refused"' in log


def test_recon_run_end_to_end_with_canned_tools(
    program: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from redbounty import cli
    from redbounty.recon import CannedRunner

    _tools_present(monkeypatch)
    canned = CannedRunner(
        {
            "subfinder": "api.example.com\nadmin.example.com\n",
            "httpx": '{"url": "https://api.example.com"}\n',
            "katana": "https://api.example.com/v1/users?id=1\n",
        }
    )
    monkeypatch.setattr(cli, "SubprocessRunner", lambda paths: canned)
    result = runner.invoke(app, ["recon", "run", program])
    assert result.exit_code == 0, result.output
    assert "1 refused (out of scope)" in result.output
    assert "next: redbounty diff acme" in result.output
    assert "+ https://api.example.com/v1/users?id" in runner.invoke(app, ["diff", program]).output


@pytest.mark.parametrize("args", [["--severity", "unknown"], ["--tools", "nmap"], ["--depth", "9"]])
def test_recon_run_validates_options(program: str, args: list[str]) -> None:
    result = runner.invoke(app, ["recon", "run", program, *args])
    assert result.exit_code in (1, 2)
    assert "Traceback" not in result.output


def test_an_unusable_database_is_one_line_not_a_traceback(home: Path, tmp_path: Path) -> None:
    not_a_database = tmp_path / "notes.txt"
    not_a_database.write_text("this is not sqlite " * 200, encoding="utf-8")
    result = runner.invoke(app, ["--db", str(not_a_database), "program", "list"])
    assert result.exit_code == 1
    assert "cannot open the database" in result.output
    assert "Traceback" not in result.output


def test_a_database_from_a_newer_version_is_refused_cleanly(home: Path, tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "future.db"
    with sqlite3.connect(path) as conn:
        conn.execute("PRAGMA user_version = 9999")
    result = runner.invoke(app, ["--db", str(path), "program", "list"])
    assert result.exit_code == 1
    assert "cannot open the database" in result.output and "Traceback" not in result.output


def test_an_unwritable_log_location_stops_the_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocker = tmp_path / "home"
    blocker.write_text("a file where the state folder should be", encoding="utf-8")
    monkeypatch.setenv(config.HOME_ENV, str(blocker))
    monkeypatch.delenv(config.DB_ENV, raising=False)
    result = runner.invoke(app, ["program", "list"])
    assert result.exit_code == 1
    assert "cannot write the log file" in result.output and "Traceback" not in result.output


def test_version_names_the_tool(home: Path) -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0 and result.output.startswith("redbounty ")


def test_scope_lint_needs_no_database_and_gates_a_target_list(home: Path, tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(SCOPE_FILE, encoding="utf-8")
    good = tmp_path / "good.txt"
    good.write_text("# staging\napp.example.com\nhttps://api.example.com/v1\n\n", encoding="utf-8")
    mixed = tmp_path / "mixed.txt"
    mixed.write_text("app.example.com\nadmin.example.com\nexample.org\n", encoding="utf-8")

    result = runner.invoke(app, ["scope", "lint", str(scope_file)])
    assert result.exit_code == 0 and "1 in-scope, 1 out-of-scope" in result.output

    result = runner.invoke(app, ["scope", "lint", str(scope_file), "--targets", str(good)])
    assert result.exit_code == 0 and "all 2 target(s) in scope" in result.output

    result = runner.invoke(app, ["scope", "lint", str(scope_file), "--targets", str(mixed)])
    assert result.exit_code == EXIT_SCOPE_REFUSED
    assert "REFUSE  admin.example.com" in result.output
    assert "REFUSE  example.org" in result.output
    assert "2 of 3 target(s) refused" in result.output
    assert not (home / "redbounty.db").exists()


def test_scope_lint_rejects_a_bad_scope_file_and_an_empty_target_list(
    home: Path, tmp_path: Path
) -> None:
    bad = tmp_path / "scope.txt"
    bad.write_text("*.com\n", encoding="utf-8")
    result = runner.invoke(app, ["scope", "lint", str(bad)])
    assert result.exit_code == 1 and "invalid scope" in result.output

    good = tmp_path / "ok.txt"
    good.write_text(SCOPE_FILE, encoding="utf-8")
    empty = tmp_path / "targets.txt"
    empty.write_text("# nothing yet\n", encoding="utf-8")
    result = runner.invoke(app, ["scope", "lint", str(good), "--targets", str(empty)])
    assert result.exit_code == 1 and "lists no targets" in result.output


def test_a_scope_file_with_a_byte_order_mark_is_read(home: Path, tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_bytes(b"\xef\xbb\xbf# my scope\n*.example.com\n")
    result = runner.invoke(app, ["scope", "lint", str(scope_file)])
    assert result.exit_code == 0, result.output


def test_program_add_echoes_the_rules_and_warns_about_an_idle_exclusion(
    home: Path, tmp_path: Path
) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("*.example.com\n!admin.exmaple.com\n", encoding="utf-8")
    result = runner.invoke(
        app, ["program", "add", "--name", "typo", "--scope-file", str(scope_file)]
    )
    assert result.exit_code == 0
    assert "  *.example.com" in result.output and "  admin.exmaple.com" in result.output
    assert "warning: out-of-scope rule admin.exmaple.com does not overlap" in result.output


def test_a_pasted_heading_cannot_become_a_program(home: Path, tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(
        "in-scope:\n*.example.com\nout-of-scope:\nadmin.example.com\n", encoding="utf-8"
    )
    result = runner.invoke(
        app, ["program", "add", "--name", "hdr", "--scope-file", str(scope_file)]
    )
    assert result.exit_code == 1 and "invalid scope" in result.output
    assert "hdr" not in runner.invoke(app, ["program", "list"]).output


def test_an_empty_cwe_is_rejected_instead_of_silently_ignored(program: str) -> None:
    runner.invoke(app, ["finding", "add", program, "--title", "x", "--cwe", "79"])
    result = runner.invoke(app, ["finding", "update", "1", "--cwe", ""])
    assert result.exit_code == 1 and "--cwe needs a value" in result.output


def test_recon_run_refuses_to_start_when_a_tool_config_is_unsafe(
    program: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from redbounty import cli

    _tools_present(monkeypatch)
    monkeypatch.setattr(cli, "SubprocessRunner", _NeverRun)
    monkeypatch.setattr(
        cli, "risky_tool_settings", lambda tools: ["httpx: config sets 'follow-redirects'"]
    )
    result = runner.invoke(app, ["recon", "run", program])
    assert result.exit_code == 1
    assert "follow-redirects" in result.output and "nothing was started" in result.output


def test_diff_type_filter_applies_to_the_gone_list_too(home: Path) -> None:
    from redbounty.store import Store

    assert runner.invoke(app, ["demo"]).exit_code == 0
    with Store(home / "redbounty.db") as store:
        program_id = store.get_program("demo").id
        assert store.mark_assets_gone(program_id, ["host"], store.now()) == 3
    everything = runner.invoke(app, ["diff", "demo", "--gone"])
    assert "no longer seen: 3" in everything.output and "- host" in everything.output
    filtered = runner.invoke(app, ["diff", "demo", "--type", "endpoint", "--gone"])
    assert "no longer seen" not in filtered.output and "- host" not in filtered.output
