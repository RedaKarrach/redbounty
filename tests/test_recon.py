"""Recon pipeline, driven with canned tool output. No process is ever started."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FakeClock

from redbounty.diff import diff_run
from redbounty.recon import (
    NUCLEI_EXCLUDED_TAGS,
    NUCLEI_FORBIDDEN_FLAGS,
    CannedRunner,
    Limits,
    ReconError,
    ReconOptions,
    ReconPipeline,
    RunReport,
    ToolCall,
    ToolError,
    ToolResult,
    detect_tools,
    gau_argv,
    httpx_argv,
    katana_argv,
    nuclei_argv,
    parse_httpx,
    parse_nuclei,
    parse_url,
    subfinder_argv,
)
from redbounty.scope import ScopeGate, ScopeViolation, parse_scope_text
from redbounty.store import NotFoundError, Store

SCOPE = "*.example.com\nexample.com\n!admin.example.com\n!*.corp.example.com\n"
LIMITS = Limits(rate_limit=3, concurrency=2)


def jsonl(*records: dict[str, object]) -> str:
    return "".join(json.dumps(record) + "\n" for record in records)


def hit(template: str, at: str, severity: str = "medium", **info: object) -> dict[str, object]:
    return {
        "template-id": template,
        "matched-at": at,
        "info": {"name": template.title(), "severity": severity, **info},
    }


OUTPUTS: dict[str, str | ToolResult | ToolError] = {
    "subfinder": "www.example.com\napi.example.com\nadmin.example.com\n"
    "vpn.corp.example.com\ntracker.thirdparty.test\n",
    "httpx": jsonl({"url": "https://www.example.com"}, {"url": "https://api.example.com:8443"}),
    "katana": "https://www.example.com/login?next=/home\n"
    "https://www.example.com/app.js\n"
    "https://www.example.com/logo.png\n"
    "https://admin.example.com/panel\n"
    "https://evil.test/www.example.com\n"
    "mailto:security@example.com\n",
    "gau": "https://api.example.com:8443/v1/users?id=1&sort=asc\n"
    "https://thirdparty.test/?u=https://www.example.com\n",
    "nuclei": jsonl(
        hit(
            "git-config",
            "https://www.example.com/.git/config",
            classification={"cwe-id": ["cwe-200"]},
        ),
        hit("tech-detect", "https://www.example.com", "info"),
        hit("takeover", "https://admin.example.com", "high"),
    ),
}


def build(
    store: Store,
    tmp_path: Path,
    outputs: dict[str, str | ToolResult | ToolError] | None = None,
    *,
    scope: str = SCOPE,
    options: ReconOptions | None = None,
) -> tuple[ReconPipeline, CannedRunner]:
    parsed = parse_scope_text(scope)
    try:
        program = store.update_program_scope(store.get_program("acme").id, parsed.to_json())
    except NotFoundError:
        program = store.add_program("acme", parsed.to_json(), rate_limit=3, concurrency=2)
    runner = CannedRunner(OUTPUTS if outputs is None else outputs)
    pipeline = ReconPipeline(
        store, program, ScopeGate(program.name, parsed), runner, tmp_path / "raw", options
    )
    return pipeline, runner


def targets_of(call: ToolCall) -> list[str]:
    """Everything one invocation was pointed at: -d value, target file, or stdin."""
    found: list[str] = []
    for flag in ("-l", "-list"):
        if flag in call.argv:
            path = Path(call.argv[call.argv.index(flag) + 1])
            found += path.read_text(encoding="utf-8").split()
    if "-d" in call.argv and call.tool == "subfinder":
        found.append(call.argv[call.argv.index("-d") + 1])
    found += (call.stdin or "").split()
    return found


def all_targets(runner: CannedRunner, tool: str | None = None) -> list[str]:
    return [t for call in runner.calls if tool in (None, call.tool) for t in targets_of(call)]


def stage(report: RunReport, tool: str):
    return next(s for s in report.stages if s.tool == tool)


def asset_values(store: Store, kind: str) -> list[str]:
    return [a.value for a in store.list_assets(store.get_program("acme").id, type=kind)]


# -- command lines (hard rules 2 and 4) ------------------------------------


def test_nuclei_command_is_rate_limited_and_non_intrusive(tmp_path: Path) -> None:
    argv = nuclei_argv(tmp_path / "t.txt", LIMITS, ("low", "high"))
    assert argv[argv.index("-rl") + 1] == "3"
    assert argv[argv.index("-c") + 1] == "2"
    assert argv[argv.index("-bs") + 1] == "1"
    assert argv[argv.index("-s") + 1] == "low,high"
    assert argv[argv.index("-etags") + 1].split(",") == list(NUCLEI_EXCLUDED_TAGS)
    assert {"dos", "fuzz", "intrusive"} <= set(NUCLEI_EXCLUDED_TAGS)
    assert "-ni" in argv and "-dr" in argv
    assert not NUCLEI_FORBIDDEN_FLAGS.intersection(argv)
    assert {"-dast", "-fuzz", "-headless", "-code", "-itags"} <= NUCLEI_FORBIDDEN_FLAGS


@pytest.mark.parametrize("severities", [(), ("unknown",), ("high", "nuclear"), ("HIGH",)])
def test_nuclei_rejects_severities_outside_the_safe_list(
    tmp_path: Path, severities: tuple[str, ...]
) -> None:
    with pytest.raises(ValueError):
        nuclei_argv(tmp_path / "t.txt", LIMITS, severities)
    with pytest.raises(ValueError):
        ReconOptions(severities=severities)


def test_default_options_use_all_five_severities_and_tools() -> None:
    options = ReconOptions()
    assert options.severities == ("info", "low", "medium", "high", "critical")
    assert options.tools == ("subfinder", "httpx", "katana", "gau", "nuclei")


@pytest.mark.parametrize(
    "kwargs",
    [{"tools": ()}, {"tools": ("nmap",)}, {"crawl_depth": 0}, {"crawl_depth": 9}, {"timeout": 0}],
)
def test_options_are_validated(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        ReconOptions(**kwargs)  # type: ignore[arg-type]


def test_httpx_command_is_rate_limited_and_does_not_follow_redirects(tmp_path: Path) -> None:
    argv = httpx_argv(tmp_path / "t.txt", LIMITS)
    assert argv[argv.index("-rl") + 1] == "3" and argv[argv.index("-t") + 1] == "2"
    assert "-fr" not in argv and "-follow-redirects" not in argv


def test_katana_command_stays_on_the_exact_host(tmp_path: Path) -> None:
    argv = katana_argv(tmp_path / "t.txt", LIMITS, depth=2)
    assert argv[argv.index("-fs") + 1] == "fqdn"
    assert argv[argv.index("-rl") + 1] == "3"
    assert argv[argv.index("-c") + 1] == "2" and argv[argv.index("-p") + 1] == "1"
    assert argv[argv.index("-d") + 1] == "2"
    assert "-aff" not in argv and "-headless" not in argv and "-hl" not in argv


def test_gau_command_does_not_include_subdomains() -> None:
    assert gau_argv(LIMITS) == ["--threads", "2"]


def test_subfinder_only_accepts_a_root_from_the_gate() -> None:
    gate = ScopeGate("acme", parse_scope_text(SCOPE))
    (root,) = gate.enumeration_roots()
    assert subfinder_argv(root) == ["-silent", "-duc", "-d", "example.com"]
    with pytest.raises(TypeError):
        subfinder_argv("example.com")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        subfinder_argv(gate.enforce("www.example.com"))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs", [{"rate_limit": 0, "concurrency": 1}, {"rate_limit": 1, "concurrency": 0}]
)
def test_limits_must_be_positive(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        Limits(**kwargs)


# -- tool detection --------------------------------------------------------


def test_detect_tools_reports_missing_binaries_without_raising() -> None:
    present = {"subfinder": "/bin/subfinder", "httpx": "/bin/httpx"}
    found = detect_tools(which=present.get, probe_httpx=lambda _: None, environ={})
    statuses = {s.name: s for s in found}
    assert statuses["subfinder"].ok and statuses["httpx"].ok
    for name in ("katana", "gau", "nuclei"):
        assert not statuses[name].ok and statuses[name].path is None
        assert "not found" in statuses[name].detail


def test_detect_tools_flags_the_wrong_httpx() -> None:
    (status,) = detect_tools(
        ["httpx"],
        which={"httpx": "/venv/bin/httpx"}.get,
        probe_httpx=lambda _: "is the Python client",
        environ={},
    )
    assert not status.ok and status.path == "/venv/bin/httpx"
    assert "Python" in status.detail and "REDBOUNTY_HTTPX" in status.detail


def test_detect_tools_falls_back_to_httpx_toolkit_when_httpx_is_the_python_client() -> None:
    present = {"httpx": "/venv/bin/httpx", "httpx-toolkit": "/usr/bin/httpx-toolkit"}
    wrong = {"/venv/bin/httpx": "is the Python client"}
    (status,) = detect_tools(["httpx"], which=present.get, probe_httpx=wrong.get, environ={})
    assert status.ok and status.path == "/usr/bin/httpx-toolkit"


def test_detect_tools_honours_a_per_tool_path_override() -> None:
    present = {"nuclei": "/usr/bin/nuclei", "/opt/pd/nuclei": "/opt/pd/nuclei"}
    (status,) = detect_tools(
        ["nuclei"], which=present.get, environ={"REDBOUNTY_NUCLEI": "/opt/pd/nuclei"}
    )
    assert status.ok and status.path == "/opt/pd/nuclei"


def test_detect_tools_reports_an_override_that_points_nowhere() -> None:
    present = {"nuclei": "/usr/bin/nuclei"}
    (status,) = detect_tools(
        ["nuclei"], which=present.get, environ={"REDBOUNTY_NUCLEI": "/missing/nuclei"}
    )
    # The override is not silently replaced by whatever is on PATH.
    assert not status.ok and status.path is None
    assert "REDBOUNTY_NUCLEI" in status.detail


@pytest.mark.parametrize(
    "banner",
    [
        "Usage: httpx [OPTIONS] URL\n\nError: No such option: -v",
        "The httpx command line client could not run because the required dependencies "
        "were not installed.\nMake sure you've installed everything with: pip install 'httpx[cli]'",
    ],
)
def test_the_python_httpx_client_is_recognised_by_its_banner(
    banner: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from redbounty import recon

    class Finished:
        stdout, stderr, returncode = "", banner, 1

    monkeypatch.setattr(recon.subprocess, "run", lambda *args, **kwargs: Finished())
    assert "Python" in (recon._probe_httpx("/venv/bin/httpx") or "")


def test_an_unrecognised_httpx_banner_is_not_treated_as_the_wrong_tool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from redbounty import recon

    class Finished:
        stdout, stderr, returncode = "", "[INF] Current Version: v1.6.9", 0

    monkeypatch.setattr(recon.subprocess, "run", lambda *args, **kwargs: Finished())
    assert recon._probe_httpx("/go/bin/httpx") is None


# -- parsing ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "base", "path_url", "params"),
    [
        (
            "https://API.Example.com/v1/Users?id=1&id=2&sort=a#top",
            "https://api.example.com",
            "https://api.example.com/v1/Users",
            ("id", "sort"),
        ),
        ("http://example.com:80", "http://example.com", "http://example.com/", ()),
        ("https://example.com:443/a", "https://example.com", "https://example.com/a", ()),
        (
            "https://example.com:8443/a?x",
            "https://example.com:8443",
            "https://example.com:8443/a",
            ("x",),
        ),
        (
            "http://[2001:db8::1]:8080/x",
            "http://[2001:db8::1]:8080",
            "http://[2001:db8::1]:8080/x",
            (),
        ),
    ],
)
def test_parse_url(raw: str, base: str, path_url: str, params: tuple[str, ...]) -> None:
    parsed = parse_url(raw)
    assert parsed is not None
    assert (parsed.base, parsed.path_url, parsed.params) == (base, path_url, params)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "mailto:a@example.com",
        "javascript:alert(1)",
        "ftp://example.com/x",
        "https://",
        "https://exa mple.com/",
        "https://example.com:99999/",
        "/relative/path",
    ],
)
def test_parse_url_rejects_non_http_and_malformed(raw: str) -> None:
    assert parse_url(raw) is None


def test_parse_httpx_reads_json_lines_and_tolerates_noise() -> None:
    stdout = (
        jsonl({"url": "https://a.example.com", "status_code": 200})
        + "not json at all\n{broken\n"
        + jsonl({"input": "b.example.com"}, ["a", "list"])
        + "https://c.example.com [200]\n"
    )
    assert parse_httpx(stdout) == ["https://a.example.com", "https://c.example.com"]


def test_parse_nuclei_normalises_and_deduplicates() -> None:
    stdout = (
        jsonl(
            hit("xss", "https://a.example.com/?q=1", "HIGH", classification={"cwe-id": ["CWE-79"]}),
            hit("xss", "https://a.example.com/?q=1", "high"),
            hit("odd", "https://a.example.com", "unknown"),
            {"template-id": "no-location"},
        )
        + "garbage\n"
    )
    hits = parse_nuclei(stdout)
    assert [(h.template_id, h.severity, h.cwe) for h in hits] == [
        ("xss", "high", "CWE-79"),
        ("odd", "info", None),
    ]


# -- the pipeline and the gate ---------------------------------------------


def test_out_of_scope_hosts_never_reach_any_tool(store: Store, tmp_path: Path) -> None:
    pipeline, runner = build(store, tmp_path)
    report = pipeline.run()
    assert report.status == "completed"

    assert all_targets(runner, "subfinder") == ["example.com"]
    assert sorted(all_targets(runner, "httpx")) == [
        "api.example.com",
        "example.com",
        "www.example.com",
    ]
    assert all_targets(runner, "katana") == [
        "https://www.example.com",
        "https://api.example.com:8443",
    ]
    assert all_targets(runner, "nuclei") == all_targets(runner, "katana")
    assert sorted(all_targets(runner, "gau")) == sorted(all_targets(runner, "httpx"))
    everything = " ".join(all_targets(runner))
    for forbidden in ("admin.example.com", "corp.example.com", "thirdparty.test", "evil.test"):
        assert forbidden not in everything
    assert stage(report, "subfinder").refused == 3


def test_only_output_about_cleared_hosts_is_stored(store: Store, tmp_path: Path) -> None:
    pipeline, _ = build(store, tmp_path)
    report = pipeline.run()

    assert asset_values(store, "subdomain") == ["api.example.com", "example.com", "www.example.com"]
    assert asset_values(store, "host") == [
        "https://api.example.com:8443",
        "https://www.example.com",
    ]
    # static files, the off-host links and the mailto: are gone; app.js is kept
    assert asset_values(store, "endpoint") == [
        "https://www.example.com/app.js",
        "https://www.example.com/login",
    ]
    assert asset_values(store, "url") == ["https://api.example.com:8443/v1/users"]
    assert asset_values(store, "param") == [
        "https://api.example.com:8443/v1/users?id",
        "https://api.example.com:8443/v1/users?sort",
        "https://www.example.com/login?next",
    ]
    assert stage(report, "katana").refused == 2
    assert stage(report, "gau").refused == 1
    assert report.new_assets == len(store.list_assets(pipeline.program.id)) == 11


def test_program_limits_reach_every_active_tool(store: Store, tmp_path: Path) -> None:
    pipeline, runner = build(store, tmp_path)
    pipeline.run()
    by_tool = {call.tool: call.argv for call in runner.calls}
    for tool in ("httpx", "katana", "nuclei"):
        argv = by_tool[tool]
        assert argv[argv.index("-rl") + 1] == "3", tool
    assert by_tool["httpx"][by_tool["httpx"].index("-t") + 1] == "2"
    assert by_tool["gau"] == ("--threads", "2")


def test_nuclei_hits_become_unverified_ideas_and_are_not_refiled(
    store: Store, tmp_path: Path, clock: FakeClock
) -> None:
    pipeline, _ = build(store, tmp_path)
    report = pipeline.run()
    found = store.list_findings(pipeline.program.id)
    assert [(f.title, f.severity, f.cwe, f.status) for f in found] == [
        ("Git-Config [git-config] on https://www.example.com", "medium", "CWE-200", "idea"),
        ("Tech-Detect [tech-detect] on https://www.example.com", "info", None, "idea"),
    ]
    assert "Unverified" in found[0].notes
    assert found[0].asset_id is not None
    assert store.get_asset(found[0].asset_id).value == "https://www.example.com"
    # the hit on the excluded host was dropped
    assert stage(report, "nuclei").refused == 1 and report.new_findings == 2

    store.update_finding(found[1].id, status="invalid")
    clock.advance(hours=1)
    again = build(store, tmp_path)[0].run()
    assert again.new_findings == 0
    assert len(store.list_findings(pipeline.program.id)) == 2
    assert store.get_finding(found[1].id).status == "invalid"


def test_out_of_scope_target_aborts_before_any_tool_runs(store: Store, tmp_path: Path) -> None:
    options = ReconOptions(targets=("www.example.com", "admin.example.com"))
    pipeline, runner = build(store, tmp_path, options=options)
    with pytest.raises(ScopeViolation) as excinfo:
        pipeline.run()
    assert excinfo.value.decision.target == "admin.example.com"
    assert runner.calls == []
    (scan,) = store.list_scans(pipeline.program.id)
    assert (scan.tool, scan.status) == ("pipeline", "refused")
    assert store.list_assets(pipeline.program.id) == []


def test_explicit_target_limits_the_run_to_that_host(store: Store, tmp_path: Path) -> None:
    options = ReconOptions(targets=("https://API.example.com/v1",))
    pipeline, runner = build(store, tmp_path, options=options)
    report = pipeline.run()
    assert "subfinder" not in {call.tool for call in runner.calls}
    assert stage(report, "subfinder").status == "skipped"
    assert all_targets(runner, "httpx") == ["api.example.com"]
    assert all_targets(runner, "katana") == ["https://api.example.com:8443"]
    assert asset_values(store, "host") == ["https://api.example.com:8443"]


def test_known_hosts_are_rechecked_when_scope_tightens(
    store: Store, tmp_path: Path, clock: FakeClock
) -> None:
    build(store, tmp_path)[0].run()
    assert "api.example.com" in asset_values(store, "subdomain")

    clock.advance(days=1)
    tighter = SCOPE + "!api.example.com\n"
    quiet = {"subfinder": "", "httpx": "", "katana": "", "gau": "", "nuclei": ""}
    pipeline, runner = build(store, tmp_path, quiet, scope=tighter)
    pipeline.run()
    assert "api.example.com" not in " ".join(all_targets(runner))
    assert sorted(all_targets(runner, "httpx")) == ["example.com", "www.example.com"]


def test_stored_live_hosts_are_reused_only_if_still_cleared(
    store: Store, tmp_path: Path, clock: FakeClock
) -> None:
    build(store, tmp_path)[0].run()
    clock.advance(days=1)
    options = ReconOptions(tools=("katana", "nuclei"))
    pipeline, runner = build(store, tmp_path, scope=SCOPE + "!api.example.com\n", options=options)
    report = pipeline.run()
    assert {call.tool for call in runner.calls} == {"katana", "nuclei"}
    assert all_targets(runner) == ["https://www.example.com"] * 2
    assert stage(report, "httpx").status == "skipped"


def test_target_file_writer_is_a_last_line_of_defence(store: Store, tmp_path: Path) -> None:
    pipeline, _ = build(store, tmp_path)
    pipeline._report = RunReport("acme", 1, tmp_path)
    with pytest.raises(ScopeViolation):
        pipeline._targets("httpx", ["www.example.com", "admin.example.com"])
    assert not (tmp_path / "httpx.targets.txt").exists()


def test_scope_with_nothing_to_enumerate_is_an_error(store: Store, tmp_path: Path) -> None:
    pipeline, runner = build(store, tmp_path, scope="203.0.113.0/24\n")
    with pytest.raises(ReconError, match="nothing to scan"):
        pipeline.run()
    assert runner.calls == []
    assert store.list_scans(pipeline.program.id)[0].status == "failed"


def test_gate_and_program_must_match(store: Store, tmp_path: Path) -> None:
    pipeline, runner = build(store, tmp_path)
    other = ScopeGate("someone-else", parse_scope_text("*.other.test"))
    with pytest.raises(ReconError):
        ReconPipeline(store, pipeline.program, other, runner, tmp_path)


# -- failures --------------------------------------------------------------


def test_a_tool_that_cannot_run_fails_its_stage_but_not_the_rest(
    store: Store, tmp_path: Path
) -> None:
    outputs = {**OUTPUTS, "katana": ToolError("katana timed out after 5s")}
    report = build(store, tmp_path, outputs)[0].run()
    assert report.status == "failed"
    assert (stage(report, "katana").status, stage(report, "katana").detail) == (
        "failed",
        "katana timed out after 5s",
    )
    assert stage(report, "nuclei").status == "completed"
    scans = {s.tool: s.status for s in store.list_scans(store.get_program("acme").id)}
    assert scans["katana"] == "failed" and scans["nuclei"] == "completed"
    assert scans["pipeline"] == "failed"


def test_nonzero_exit_is_reported_and_partial_output_kept(store: Store, tmp_path: Path) -> None:
    partial = ToolResult(
        2, jsonl({"url": "https://www.example.com"}), "panic: boom\nfatal: gave up\n"
    )
    report = build(store, tmp_path, {**OUTPUTS, "httpx": partial})[0].run()
    httpx = stage(report, "httpx")
    assert httpx.status == "failed" and httpx.detail == "exit 2: fatal: gave up"
    assert asset_values(store, "host") == ["https://www.example.com"]
    assert (report.raw_dir / "httpx.err").read_text(encoding="utf-8").startswith("panic")


def test_raw_output_and_target_lists_are_kept(store: Store, tmp_path: Path) -> None:
    report = build(store, tmp_path)[0].run()
    assert "admin.example.com" in (report.raw_dir / "subfinder.out").read_text(encoding="utf-8")
    targets = (report.raw_dir / "httpx.targets.txt").read_text(encoding="utf-8")
    assert "admin.example.com" not in targets and "www.example.com" in targets
    run_scan = store.get_scan(report.run_id)
    assert run_scan.raw_path == str(report.raw_dir) and run_scan.finished_at is not None


# -- change tracking -------------------------------------------------------


def test_second_run_marks_missing_assets_gone_and_diff_shows_both_sides(
    store: Store, tmp_path: Path, clock: FakeClock
) -> None:
    build(store, tmp_path)[0].run()
    clock.advance(days=1)
    changed = {
        **OUTPUTS,
        "subfinder": "www.example.com\nstaging.example.com\n",
        "httpx": jsonl({"url": "https://www.example.com"}, {"url": "https://staging.example.com"}),
    }
    report = build(store, tmp_path, changed)[0].run()
    program_id = store.get_program("acme").id

    result = diff_run(store, program_id)
    assert [a.value for a in result.new["subdomain"]] == ["staging.example.com"]
    assert [a.value for a in result.new["host"]] == ["https://staging.example.com"]
    assert [a.value for a in result.gone["subdomain"]] == ["api.example.com"]
    assert [a.value for a in result.gone["host"]] == ["https://api.example.com:8443"]
    assert report.gone == result.gone_count


def test_a_targeted_run_does_not_mark_other_assets_gone(
    store: Store, tmp_path: Path, clock: FakeClock
) -> None:
    build(store, tmp_path)[0].run()
    clock.advance(days=1)
    report = build(store, tmp_path, options=ReconOptions(targets=("www.example.com",)))[0].run()
    assert report.gone == 0
    assert all(a.status == "active" for a in store.list_assets(store.get_program("acme").id))


def test_a_name_passive_sources_dropped_stays_active_while_it_still_answers(
    store: Store, tmp_path: Path, clock: FakeClock
) -> None:
    build(store, tmp_path)[0].run()
    clock.advance(days=1)
    # subfinder no longer lists api.example.com, but httpx still gets an answer from it.
    report = build(store, tmp_path, {**OUTPUTS, "subfinder": "www.example.com\n"})[0].run()
    assert report.gone == 0
    program_id = store.get_program("acme").id
    assert "api.example.com" in [
        a.value for a in store.list_assets(program_id, type="subdomain", status="active")
    ]


def test_endpoints_urls_and_params_are_never_marked_gone(
    store: Store, tmp_path: Path, clock: FakeClock
) -> None:
    build(store, tmp_path)[0].run()
    clock.advance(days=1)
    report = build(store, tmp_path, {**OUTPUTS, "katana": "", "gau": ""})[0].run()
    assert report.gone == 0
    program_id = store.get_program("acme").id
    for kind in ("endpoint", "url", "param"):
        assets = store.list_assets(program_id, type=kind)
        assert assets and all(a.status == "active" for a in assets), kind


def test_nothing_is_marked_gone_when_the_probe_did_not_finish(
    store: Store, tmp_path: Path, clock: FakeClock
) -> None:
    build(store, tmp_path)[0].run()
    clock.advance(days=1)
    broken = {**OUTPUTS, "subfinder": "www.example.com\n", "httpx": ToolError("httpx timed out")}
    report = build(store, tmp_path, broken)[0].run()
    assert report.status == "failed" and report.gone == 0
    assert all(a.status == "active" for a in store.list_assets(store.get_program("acme").id))


def test_a_gone_host_comes_back_as_active_not_as_new(
    store: Store, tmp_path: Path, clock: FakeClock
) -> None:
    build(store, tmp_path)[0].run()
    clock.advance(days=1)
    quiet = {
        **OUTPUTS,
        "subfinder": "www.example.com\n",
        "httpx": jsonl({"url": "https://www.example.com"}),
    }
    assert build(store, tmp_path, quiet)[0].run().gone == 2  # the name and its service
    clock.advance(days=1)
    build(store, tmp_path)[0].run()
    program_id = store.get_program("acme").id
    result = diff_run(store, program_id)
    assert result.new_count == 0
    assert all(a.status == "active" for a in store.list_assets(program_id, type="host"))


def test_a_template_matching_several_paths_keeps_every_location(
    store: Store, tmp_path: Path
) -> None:
    outputs = {
        **OUTPUTS,
        "nuclei": jsonl(
            hit("backup-file", "https://www.example.com/db.sql"),
            hit("backup-file", "https://www.example.com/old/site.zip"),
        ),
    }
    report = build(store, tmp_path, outputs)[0].run()
    (finding,) = store.list_findings(store.get_program("acme").id)
    assert stage(report, "nuclei").seen == 2 and report.new_findings == 1
    assert "https://www.example.com/db.sql" in finding.notes
    assert "https://www.example.com/old/site.zip" in finding.notes


# -- fixes from the independent review --------------------------------------


def test_param_names_cannot_smuggle_a_newline_into_an_asset() -> None:
    parsed = parse_url("https://www.example.com/p?id%0A=1&ok=2")
    assert parsed is not None and parsed.params == ("ok",)


def test_one_failing_subfinder_root_keeps_what_the_other_roots_found(
    store: Store, tmp_path: Path
) -> None:
    class HalfBroken(CannedRunner):
        def run(self, tool, argv, *, stdin=None, timeout):  # type: ignore[no-untyped-def]
            if tool == "subfinder" and "example.org" in argv:
                self.calls.append(ToolCall(tool, tuple(argv), stdin))
                raise ToolError("subfinder timed out")
            return super().run(tool, argv, stdin=stdin, timeout=timeout)

    pipeline, _ = build(store, tmp_path, scope="*.example.com\n*.example.org\n")
    pipeline.runner = HalfBroken({**OUTPUTS, "subfinder": "www.example.com\napi.example.com\n"})
    report = pipeline.run()
    assert stage(report, "subfinder").status == "failed"
    assert "example.org" in stage(report, "subfinder").detail
    assert asset_values(store, "subdomain") == ["api.example.com", "www.example.com"]
    assert stage(report, "httpx").status == "completed"


def test_the_run_row_is_closed_when_the_raw_folder_cannot_be_created(
    store: Store, tmp_path: Path
) -> None:
    blocker = tmp_path / "raw"
    blocker.write_text("a file where the folder should be", encoding="utf-8")
    pipeline, runner = build(store, tmp_path)
    with pytest.raises(ReconError, match="raw output folder"):
        pipeline.run()
    assert runner.calls == []
    assert [s.status for s in store.list_scans(store.get_program("acme").id)] == ["failed"]


@pytest.mark.parametrize("name", ["..", "...", "nul", "con", "a/../../b", "C:\\x"])
def test_a_program_name_cannot_move_raw_output_outside_its_folder(
    store: Store, tmp_path: Path, name: str
) -> None:
    scope = parse_scope_text(SCOPE)
    program = store.add_program(name, scope.to_json())
    root = tmp_path / "raw"
    pipeline = ReconPipeline(
        store, program, ScopeGate(program.name, scope), CannedRunner(OUTPUTS), root
    )
    report = pipeline.run()
    assert report.raw_dir.is_dir()
    assert report.raw_dir.resolve().parent.parent == root.resolve()
    assert report.raw_dir.parent.name.endswith(f"-{program.id}")


def test_an_interrupted_run_is_closed_by_the_next_one(store: Store, tmp_path: Path) -> None:
    pipeline, _ = build(store, tmp_path)
    program_id = store.get_program("acme").id
    stuck = store.start_scan(program_id, "pipeline")  # what a killed process leaves behind
    pipeline.run()
    assert store.get_scan(stuck.id).status == "failed"


def test_target_files_hold_the_gates_canonical_form(store: Store, tmp_path: Path) -> None:
    pipeline, runner = build(
        store,
        tmp_path,
        {"httpx": ""},
        scope="2001:db8::/32\nexample.com\n",
        options=ReconOptions(targets=("2001:DB8::0001", "EXAMPLE.com.")),
    )
    pipeline.run()
    assert all_targets(runner, "httpx") == ["[2001:db8::1]", "example.com"]


@pytest.mark.parametrize(
    "target",
    [
        "https://www.example.com/path",
        "https://www.example.com\nevil.test",
        "HTTPS://www.example.com",
    ],
)
def test_a_url_target_must_be_a_canonical_base_url(
    store: Store, tmp_path: Path, target: str
) -> None:
    pipeline, _ = build(store, tmp_path)
    pipeline._report = RunReport("acme", 1, tmp_path)
    with pytest.raises((ReconError, ScopeViolation)):
        pipeline._targets("nuclei", [target])
    assert not (tmp_path / "nuclei.targets.txt").exists()


def test_a_tool_that_overruns_is_stopped_with_its_children_and_keeps_partial_output() -> None:
    import sys
    import time

    from redbounty.recon import SubprocessRunner

    child = "import time; time.sleep(60)"
    script = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {child!r}])\n"
        "print('partial line', flush=True)\n"
        "time.sleep(60)\n"
    )
    started = time.monotonic()
    result = SubprocessRunner({"slow": sys.executable}).run("slow", ["-c", script], timeout=2)
    assert time.monotonic() - started < 30
    assert result.timed_out and "partial line" in result.stdout
    assert "timeout" in result.stderr


def test_a_timeout_fails_the_stage_and_still_stores_what_was_printed(
    store: Store, tmp_path: Path
) -> None:
    partial = ToolResult(-1, jsonl({"url": "https://www.example.com"}), "stopped", timed_out=True)
    report = build(store, tmp_path, {**OUTPUTS, "httpx": partial})[0].run()
    assert stage(report, "httpx").status == "failed"
    assert "partial output kept" in stage(report, "httpx").detail
    assert asset_values(store, "host") == ["https://www.example.com"]


def test_risky_settings_in_a_tools_own_config_are_reported(tmp_path: Path) -> None:
    from redbounty.recon import risky_tool_settings

    (tmp_path / "httpx").mkdir()
    (tmp_path / "httpx" / "config.yaml").write_text(
        "# httpx config\n#follow-redirects: true\nthreads: 10\nfollow-redirects: true\n",
        encoding="utf-8",
    )
    (tmp_path / "nuclei").mkdir()
    (tmp_path / "nuclei" / "config.yaml").write_text(
        "headless: false\ninclude-tags:\n  - fuzz\nrate-limit: 50\n", encoding="utf-8"
    )
    (tmp_path / "katana").mkdir()
    (tmp_path / "katana" / "config.yaml").write_text("# all defaults\n", encoding="utf-8")

    problems = risky_tool_settings(["httpx", "katana", "nuclei", "gau"], [tmp_path])
    assert len(problems) == 2
    assert "follow-redirects" in problems[0] and problems[0].startswith("httpx:")
    assert "include-tags" in problems[1] and problems[1].startswith("nuclei:")
    assert risky_tool_settings(["httpx"], [tmp_path / "nowhere"]) == []
