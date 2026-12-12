"""Recon pipeline: subfinder -> httpx -> katana -> gau -> nuclei.

The tools are external binaries run as subprocesses; nothing is bundled or
reimplemented. Scope is enforced at three points:

* Hosts become targets only as :class:`~reconpilot.scope.ScopedHost` values,
  which the gate alone can create. Discovered subdomains go through
  ``ScopeGate.partition`` before any later stage sees them.
* Every line written to a tool's target list is passed through
  ``ScopeGate.enforce`` again at write time (:meth:`ReconPipeline._targets`).
* Tool output is kept only when it concerns a host that was a cleared input
  of that stage, so a redirect or an off-site link cannot add a target.

Nothing here exploits anything. nuclei runs with the listed severities, a
rate limit, no fuzzing/DAST, headless or code templates, no OAST callbacks,
and with DoS / fuzzing / intrusive tags excluded.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Final, Protocol
from urllib.parse import parse_qsl, urlsplit

from reconpilot import findings
from reconpilot.logs import get_logger, log_event
from reconpilot.scope import (
    InvalidTarget,
    ScopedDomain,
    ScopedHost,
    ScopeGate,
    ScopeViolation,
    normalize_host,
)
from reconpilot.store import SEVERITIES, Program, Store

_log = get_logger("recon")

TOOLS: Final = ("subfinder", "httpx", "katana", "gau", "nuclei")
PIPELINE: Final = "pipeline"  # scans.tool value that brackets one whole run
SAFE_SEVERITIES: Final = SEVERITIES
NUCLEI_EXCLUDED_TAGS: Final = ("dos", "fuzz", "fuzzing", "intrusive")
# Flags that would turn nuclei into something this tool must not run.
NUCLEI_FORBIDDEN_FLAGS: Final = frozenset(
    {"-dast", "-fuzz", "-headless", "-code", "-itags", "-include-tags", "-fr", "-follow-redirects"}
)
_GONE_TYPE_BY_TOOL: Final = {
    "subfinder": "subdomain", "httpx": "host", "katana": "endpoint", "gau": "url",
}
_STATIC_SUFFIXES: Final = frozenset(
    ".png .jpg .jpeg .gif .svg .ico .webp .bmp .css .woff .woff2 .ttf .eot .otf "
    ".mp3 .mp4 .avi .mov .webm".split()
)
_DEFAULT_PORTS: Final = {"http": 80, "https": 443}
_PARAM_RE: Final = re.compile(r"^[\w.\-\[\]]{1,64}$")
_SLUG_RE: Final = re.compile(r"[^a-z0-9._-]+")


class ReconError(Exception):
    """The run cannot proceed (not a scope refusal; see ScopeViolation)."""


class ToolError(Exception):
    """A tool could not be run or did not finish."""


# -- tool detection --------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ToolStatus:
    name: str
    path: str | None
    ok: bool
    detail: str = ""


def _probe_httpx(path: str) -> str | None:
    """Return a problem description if ``path`` is the Python ``httpx`` client.

    Two unrelated programs install an ``httpx`` command. Only a positive
    match on the wrong one is treated as a failure.
    """
    try:
        proc = subprocess.run(
            [path, "-version"], capture_output=True, text=True, timeout=15,
            stdin=subprocess.DEVNULL, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"could not be run: {exc}"
    banner = f"{proc.stdout}\n{proc.stderr}".lower()
    if "usage: httpx [options] url" in banner or "no such option" in banner:
        return "is the Python 'httpx' client, not ProjectDiscovery httpx"
    return None


def detect_tools(
    names: Sequence[str] = TOOLS,
    *,
    which: Callable[[str], str | None] = shutil.which,
    probe_httpx: Callable[[str], str | None] = _probe_httpx,
) -> list[ToolStatus]:
    """Locate the external binaries. Never raises; missing tools are reported."""
    statuses: list[ToolStatus] = []
    for name in names:
        path = which(name)
        if path is None:
            statuses.append(ToolStatus(name, None, False, "not found on PATH"))
            continue
        problem = probe_httpx(path) if name == "httpx" else None
        statuses.append(ToolStatus(name, path, problem is None, problem or ""))
    return statuses


# -- running tools ---------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ToolResult:
    returncode: int
    stdout: str
    stderr: str = ""


class ToolRunner(Protocol):
    def run(
        self, tool: str, argv: Sequence[str], *, stdin: str | None = None, timeout: float
    ) -> ToolResult: ...


class SubprocessRunner:
    """Runs the real binaries. No shell; arguments are passed as a list."""

    def __init__(self, paths: Mapping[str, str]) -> None:
        self._paths = dict(paths)

    def run(
        self, tool: str, argv: Sequence[str], *, stdin: str | None = None, timeout: float
    ) -> ToolResult:
        path = self._paths.get(tool)
        if path is None:
            raise ToolError(f"{tool} is not installed")
        try:
            proc = subprocess.run(
                [path, *argv],
                input=stdin,
                # Several of these tools read targets from stdin when it is a
                # pipe; give them an empty one unless we mean to feed them.
                stdin=None if stdin is not None else subprocess.DEVNULL,
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ToolError(f"{tool} timed out after {timeout:.0f}s") from exc
        except OSError as exc:
            raise ToolError(f"{tool} could not be started: {exc}") from exc
        return ToolResult(proc.returncode, proc.stdout, proc.stderr)


@dataclass(frozen=True, slots=True)
class ToolCall:
    tool: str
    argv: tuple[str, ...]
    stdin: str | None


class CannedRunner:
    """Replays fixed tool output. Used by the demo seed and the tests."""

    def __init__(self, outputs: Mapping[str, str | ToolResult | ToolError]) -> None:
        self._outputs = dict(outputs)
        self.calls: list[ToolCall] = []

    def run(
        self, tool: str, argv: Sequence[str], *, stdin: str | None = None, timeout: float
    ) -> ToolResult:
        self.calls.append(ToolCall(tool, tuple(argv), stdin))
        canned = self._outputs.get(tool, "")
        if isinstance(canned, ToolError):
            raise canned
        return canned if isinstance(canned, ToolResult) else ToolResult(0, canned)


# -- command lines ---------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Limits:
    """Per-program request budget (hard rule 4)."""

    rate_limit: int  # requests per second
    concurrency: int

    def __post_init__(self) -> None:
        if self.rate_limit < 1 or self.concurrency < 1:
            raise ValueError("rate_limit and concurrency must be >= 1")


def subfinder_argv(root: ScopedDomain) -> list[str]:
    if not isinstance(root, ScopedDomain):
        raise TypeError("subfinder only accepts a ScopedDomain from the scope gate")
    return ["-silent", "-duc", "-d", root.domain]


def httpx_argv(targets: Path, limits: Limits) -> list[str]:
    # No -fr: redirects are not followed, so a probe stays on the host it was given.
    return [
        "-silent", "-duc", "-json", "-l", str(targets),
        "-rl", str(limits.rate_limit), "-t", str(limits.concurrency),
    ]


def katana_argv(targets: Path, limits: Limits, depth: int) -> list[str]:
    # -fs fqdn: crawl stays on the exact hostname. katana's default (rdn) would
    # wander onto sibling subdomains, which may be out of scope.
    return [
        "-silent", "-duc", "-list", str(targets), "-d", str(depth), "-fs", "fqdn",
        "-rl", str(limits.rate_limit), "-c", str(limits.concurrency), "-p", "1",
    ]


def gau_argv(limits: Limits) -> list[str]:
    # Hosts go in on stdin; --subs is not passed, so only those hosts are queried.
    return ["--threads", str(limits.concurrency)]


def nuclei_argv(targets: Path, limits: Limits, severities: Sequence[str]) -> list[str]:
    _check_severities(severities)
    argv = [
        "-silent", "-duc", "-jsonl", "-l", str(targets),
        "-s", ",".join(severities),
        "-etags", ",".join(NUCLEI_EXCLUDED_TAGS),
        "-ni",  # no interactsh: no OAST templates, nothing sent to a third party
        "-dr",  # no redirects: an http template cannot be led to another host
        # -c templates in parallel x -bs hosts per template = open connections
        "-rl", str(limits.rate_limit), "-c", str(limits.concurrency), "-bs", "1",
    ]
    forbidden = NUCLEI_FORBIDDEN_FLAGS.intersection(argv)
    if forbidden:
        raise ReconError(f"refusing to run nuclei with {sorted(forbidden)}")
    return argv


def _check_severities(severities: Sequence[str]) -> None:
    unknown = [s for s in severities if s not in SAFE_SEVERITIES]
    if unknown or not severities:
        raise ValueError(
            f"invalid nuclei severities {list(severities)!r}; "
            f"choose from {', '.join(SAFE_SEVERITIES)}"
        )


# -- parsing ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ParsedUrl:
    host: str
    base: str  # scheme://host[:port]
    path_url: str  # base + path, no query or fragment
    params: tuple[str, ...]

    @property
    def is_static(self) -> bool:
        return PurePosixPath(urlsplit(self.path_url).path).suffix.lower() in _STATIC_SUFFIXES


def parse_url(raw: str) -> ParsedUrl | None:
    """Canonicalise an http(s) URL, or return ``None`` if it is not one."""
    try:
        parts = urlsplit(raw.strip())
        port = parts.port
        if parts.scheme not in _DEFAULT_PORTS or not parts.hostname:
            return None
        host = normalize_host(parts.hostname)
    except (ValueError, InvalidTarget):
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != _DEFAULT_PORTS[parts.scheme]:
        netloc = f"{netloc}:{port}"
    base = f"{parts.scheme}://{netloc}"
    names = {name for name, _ in parse_qsl(parts.query, keep_blank_values=True)}
    params = tuple(sorted(name for name in names if _PARAM_RE.match(name)))
    return ParsedUrl(host, base, f"{base}{parts.path or '/'}", params)


def parse_lines(stdout: str) -> list[str]:
    return list(dict.fromkeys(line.strip() for line in stdout.splitlines() if line.strip()))


def parse_httpx(stdout: str) -> list[str]:
    """URLs of responding services, from httpx JSON lines (or plain lines)."""
    urls: list[str] = []
    for line in parse_lines(stdout):
        if line.startswith("{"):
            try:
                record: Any = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = record.get("url") if isinstance(record, dict) else None
            if isinstance(url, str):
                urls.append(url)
        elif line.startswith(("http://", "https://")):
            urls.append(line.split()[0])
    return urls


@dataclass(frozen=True, slots=True)
class NucleiHit:
    template_id: str
    name: str
    severity: str
    matched_at: str
    cwe: str | None
    matcher: str | None


def parse_nuclei(stdout: str) -> list[NucleiHit]:
    hits: dict[tuple[str, str, str | None], NucleiHit] = {}
    for line in parse_lines(stdout):
        try:
            record: Any = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        template_id = record.get("template-id") or record.get("templateID")
        matched_at = record.get("matched-at") or record.get("matched") or record.get("host")
        if not isinstance(template_id, str) or not isinstance(matched_at, str):
            continue
        info = record.get("info") if isinstance(record.get("info"), dict) else {}
        severity = str(info.get("severity", "info")).lower()
        classification = info.get("classification")
        cwe_field = classification.get("cwe-id") if isinstance(classification, dict) else None
        if isinstance(cwe_field, list):
            cwe_field = cwe_field[0] if cwe_field else None
        try:
            cwe = findings.normalize_cwe(cwe_field) if isinstance(cwe_field, str) else None
        except ValueError:
            cwe = None
        matcher = record.get("matcher-name")
        hit = NucleiHit(
            template_id=template_id,
            name=str(info.get("name") or template_id),
            severity=severity if severity in SEVERITIES else "info",
            matched_at=matched_at,
            cwe=cwe,
            matcher=matcher if isinstance(matcher, str) and matcher else None,
        )
        hits.setdefault((hit.template_id, hit.matched_at, hit.matcher), hit)
    return list(hits.values())


# -- the pipeline ----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReconOptions:
    tools: tuple[str, ...] = TOOLS
    severities: tuple[str, ...] = SAFE_SEVERITIES
    crawl_depth: int = 2
    timeout: float = 1800.0  # seconds, per tool invocation
    targets: tuple[str, ...] = ()  # restrict the run to these hosts

    def __post_init__(self) -> None:
        unknown = [tool for tool in self.tools if tool not in TOOLS]
        if unknown or not self.tools:
            raise ValueError(f"unknown tools {unknown!r}; choose from {', '.join(TOOLS)}")
        _check_severities(self.severities)
        if not 1 <= self.crawl_depth <= 5:
            raise ValueError("crawl depth must be between 1 and 5")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")


@dataclass(slots=True)
class StageReport:
    tool: str
    status: str = "completed"  # completed | failed | skipped
    seen: int = 0
    new: int = 0
    refused: int = 0
    detail: str = ""


@dataclass(slots=True)
class RunReport:
    program: str
    run_id: int
    raw_dir: Path
    status: str = "running"
    stages: list[StageReport] = field(default_factory=list)
    new_findings: int = 0
    gone: int = 0
    scope_new: int = 0  # hosts taken straight from the scope file or --target

    @property
    def new_assets(self) -> int:
        staged = sum(stage.new for stage in self.stages if stage.tool != "nuclei")
        return staged + self.scope_new


class ReconPipeline:
    def __init__(
        self,
        store: Store,
        program: Program,
        gate: ScopeGate,
        runner: ToolRunner,
        raw_root: Path,
        options: ReconOptions | None = None,
    ) -> None:
        if gate.program != program.name:
            raise ReconError("scope gate belongs to a different program")
        self.store = store
        self.program = program
        self.gate = gate
        self.runner = runner
        self.raw_root = raw_root
        self.options = options or ReconOptions()
        self.limits = Limits(program.rate_limit, program.concurrency)
        self._report: RunReport | None = None

    # -- orchestration -----------------------------------------------------

    def run(self) -> RunReport:
        """Run the selected stages once. Raises ScopeViolation on a refused target."""
        run_scan = self.store.start_scan(self.program.id, PIPELINE)
        slug = _SLUG_RE.sub("-", self.program.name.lower()).strip("-") or "program"
        raw_dir = self.raw_root / slug / f"run-{run_scan.id:05d}"
        raw_dir.mkdir(parents=True, exist_ok=True)
        report = self._report = RunReport(self.program.name, run_scan.id, raw_dir)
        log_event(
            _log, logging.INFO, "recon.run.start",
            program=self.program.name, run=run_scan.id, tools=list(self.options.tools),
            rate_limit=self.limits.rate_limit, concurrency=self.limits.concurrency,
        )
        status = "failed"
        try:
            hosts = self._collect_hosts()
            if not hosts:
                raise ReconError(
                    "nothing to scan: no in-scope host is known yet. Scope with only "
                    "CIDR ranges is not expanded; pass --target for specific addresses."
                )
            live = self._probe(hosts)
            self._crawl(live, hosts)
            self._archive(hosts)
            self._scan(live, hosts)
            if not self.options.targets:
                report.gone = self._mark_gone(run_scan.started_at)
            failed = any(stage.status == "failed" for stage in report.stages)
            status = "failed" if failed else "completed"
        except ScopeViolation:
            status = "refused"
            raise
        finally:
            report.status = status
            self.store.finish_scan(run_scan.id, status, raw_path=str(raw_dir))
            log_event(
                _log, logging.INFO, "recon.run.finish",
                program=self.program.name, run=run_scan.id, status=status,
                new_assets=report.new_assets, new_findings=report.new_findings,
            )
        return report

    @property
    def _current(self) -> RunReport:
        if self._report is None:
            raise ReconError("no run in progress")
        return self._report

    def _selected(self, tool: str) -> bool:
        return tool in self.options.tools

    def _skip(self, tool: str, why: str) -> None:
        self._current.stages.append(StageReport(tool, "skipped", detail=why))

    def _stage(self, tool: str, body: Callable[[StageReport], None]) -> StageReport:
        """Run one stage under its own ``scans`` row."""
        report = StageReport(tool)
        scan = self.store.start_scan(
            self.program.id, tool, raw_path=str(self._current.raw_dir / f"{tool}.out")
        )
        status = "failed"
        try:
            body(report)
            status = report.status
        except ToolError as exc:
            report.status, report.detail = "failed", str(exc)
        except ScopeViolation:
            status = "refused"
            raise
        finally:
            self.store.finish_scan(scan.id, status)
        self._current.stages.append(report)
        log_event(
            _log, logging.INFO if report.status == "completed" else logging.WARNING,
            "recon.stage.finish", program=self.program.name, tool=tool, status=report.status,
            seen=report.seen, new=report.new, refused=report.refused, detail=report.detail,
        )
        return report

    def _invoke(
        self, tool: str, argv: list[str], report: StageReport, *, stdin: str | None = None
    ) -> str:
        """Run a tool, keep its raw output, and return stdout."""
        log_event(
            _log, logging.INFO, "recon.tool.start",
            program=self.program.name, tool=tool, argv=argv,
        )
        result = self.runner.run(tool, argv, stdin=stdin, timeout=self.options.timeout)
        with (self._current.raw_dir / f"{tool}.out").open("a", encoding="utf-8") as handle:
            handle.write(result.stdout)
        if result.stderr.strip():
            with (self._current.raw_dir / f"{tool}.err").open("a", encoding="utf-8") as handle:
                handle.write(result.stderr)
        if result.returncode != 0:
            tail = result.stderr.strip().splitlines()[-1:] or ["no error output"]
            report.status = "failed"
            report.detail = f"exit {result.returncode}: {tail[0][:200]}"
        return result.stdout

    def _targets(self, tool: str, targets: Iterable[str]) -> tuple[Path, list[str]]:
        """Write a tool's target list. Every line passes the gate, here, last.

        The inputs were already cleared upstream; a refusal at this point means
        a bug, and it stops the run rather than letting the target through.
        """
        lines: list[str] = []
        for target in dict.fromkeys(targets):
            self.gate.enforce(target)
            lines.append(target)
        path = self._current.raw_dir / f"{tool}.targets.txt"
        path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        return path, lines

    # -- stages ------------------------------------------------------------

    def _collect_hosts(self) -> dict[str, ScopedHost]:
        """Cleared hosts for this run: named in scope, enumerated, or already known."""
        if self.options.targets:
            self._skip("subfinder", "explicit --target given")
            explicit = [self.gate.enforce(target) for target in self.options.targets]
            chosen = {scoped.host: scoped for scoped in explicit}
            names = [host for host in chosen if not _is_ip(host)]
            self._current.scope_new, _ = self.store.upsert_assets(
                self.program.id, "subdomain", names, "manual"
            )
            return chosen

        hosts = {scoped.host: scoped for scoped in self.gate.listed_hosts()}
        names = [host for host in hosts if not _is_ip(host)]
        self._current.scope_new, _ = self.store.upsert_assets(
            self.program.id, "subdomain", names, "scope"
        )

        roots = self.gate.enumeration_roots()
        if not self._selected("subfinder"):
            self._skip("subfinder", "not selected")
        elif not roots:
            self._skip("subfinder", "scope has no wildcard to enumerate")
        else:
            def body(report: StageReport) -> None:
                found: list[str] = []
                for root in roots:
                    found.extend(parse_lines(self._invoke("subfinder", subfinder_argv(root), report)))
                cleared, refused = self.gate.partition(found)
                report.refused = len(refused)
                report.new, report.seen = self.store.upsert_assets(
                    self.program.id, "subdomain", [c.host for c in cleared], "subfinder"
                )
                hosts.update({c.host: c for c in cleared})

            self._stage("subfinder", body)

        # Subdomains from earlier runs are re-checked: the scope may have changed.
        known = self.store.list_assets(self.program.id, type="subdomain", status="active")
        cleared, _ = self.gate.partition(asset.value for asset in known)
        for scoped in cleared:
            hosts.setdefault(scoped.host, scoped)
        return hosts

    def _known_live(self, hosts: Mapping[str, ScopedHost]) -> list[str]:
        known = self.store.list_assets(self.program.id, type="host", status="active")
        return [a.value for a in known if _host_of(a.value) in hosts]

    def _probe(self, hosts: Mapping[str, ScopedHost]) -> list[str]:
        """httpx: which cleared hosts answer over HTTP(S)."""
        if not self._selected("httpx"):
            self._skip("httpx", "not selected; using live hosts from earlier runs")
            return self._known_live(hosts)
        live: list[str] = []

        def body(report: StageReport) -> None:
            path, _ = self._targets("httpx", hosts)
            stdout = self._invoke("httpx", httpx_argv(path, self.limits), report)
            for url in parse_httpx(stdout):
                parsed = parse_url(url)
                if parsed is None or parsed.host not in hosts:
                    report.refused += 1
                    continue
                live.append(parsed.base)
            report.new, report.seen = self.store.upsert_assets(
                self.program.id, "host", live, "httpx"
            )

        self._stage("httpx", body)
        return list(dict.fromkeys(live))

    def _store_urls(
        self,
        tool: str,
        asset_type: str,
        urls: Iterable[str],
        allowed: Mapping[str, ScopedHost],
        report: StageReport,
    ) -> None:
        paths: list[str] = []
        params: list[str] = []
        for url in urls:
            parsed = parse_url(url)
            if parsed is None:
                continue
            if parsed.host not in allowed:
                report.refused += 1
                continue
            if parsed.is_static:
                continue
            paths.append(parsed.path_url)
            params.extend(f"{parsed.path_url}?{name}" for name in parsed.params)
        new_paths, seen_paths = self.store.upsert_assets(self.program.id, asset_type, paths, tool)
        new_params, seen_params = self.store.upsert_assets(self.program.id, "param", params, tool)
        report.new, report.seen = new_paths + new_params, seen_paths + seen_params
        if report.refused:
            log_event(
                _log, logging.WARNING, "recon.output_dropped", program=self.program.name,
                tool=tool, count=report.refused, reason="host was not a cleared target",
            )

    def _crawl(self, live: Sequence[str], hosts: Mapping[str, ScopedHost]) -> None:
        """katana: endpoints and parameters on live hosts."""
        if not self._selected("katana"):
            return self._skip("katana", "not selected")
        if not live:
            return self._skip("katana", "no live hosts")

        def body(report: StageReport) -> None:
            path, _ = self._targets("katana", live)
            argv = katana_argv(path, self.limits, self.options.crawl_depth)
            stdout = self._invoke("katana", argv, report)
            self._store_urls("katana", "endpoint", parse_lines(stdout), hosts, report)

        self._stage("katana", body)

    def _archive(self, hosts: Mapping[str, ScopedHost]) -> None:
        """gau: URLs third-party archives hold for cleared hostnames (passive)."""
        if not self._selected("gau"):
            return self._skip("gau", "not selected")
        names = [host for host in hosts if not _is_ip(host)]
        if not names:
            return self._skip("gau", "no hostnames")

        def body(report: StageReport) -> None:
            _, lines = self._targets("gau", names)
            stdin = "".join(f"{line}\n" for line in lines)
            stdout = self._invoke("gau", gau_argv(self.limits), report, stdin=stdin)
            self._store_urls("gau", "url", parse_lines(stdout), hosts, report)

        self._stage("gau", body)

    def _scan(self, live: Sequence[str], hosts: Mapping[str, ScopedHost]) -> None:
        """nuclei: detection templates only; hits become 'idea' findings."""
        run_report = self._current
        if not self._selected("nuclei"):
            return self._skip("nuclei", "not selected")
        if not live:
            return self._skip("nuclei", "no live hosts")

        def body(report: StageReport) -> None:
            path, _ = self._targets("nuclei", live)
            argv = nuclei_argv(path, self.limits, self.options.severities)
            for hit in parse_nuclei(self._invoke("nuclei", argv, report)):
                parsed = parse_url(hit.matched_at)
                try:
                    host = parsed.host if parsed else normalize_host(hit.matched_at)
                except InvalidTarget:
                    host = ""
                if host not in hosts:
                    report.refused += 1
                    continue
                report.seen += 1
                location = parsed.base if parsed else hit.matched_at
                asset = (
                    self.store.find_asset(self.program.id, "host", parsed.base) if parsed else None
                )
                title = f"{hit.name} [{hit.template_id}]"
                if hit.matcher:
                    title += f" ({hit.matcher})"
                created = findings.record_tool_hit(
                    self.store, self.program.id,
                    title=f"{title} on {location}",
                    severity=hit.severity, cwe=hit.cwe,
                    asset_id=asset.id if asset else None,
                    note=f"nuclei matched at {hit.matched_at}. Unverified: confirm manually.",
                )
                if created is not None:
                    report.new += 1
            run_report.new_findings += report.new

        self._stage("nuclei", body)

    def _mark_gone(self, run_started: str) -> int:
        completed = {s.tool for s in self._current.stages if s.status == "completed"}
        types = [kind for tool, kind in _GONE_TYPE_BY_TOOL.items() if tool in completed]
        return self.store.mark_assets_gone(self.program.id, types, run_started)


def _is_ip(host: str) -> bool:
    return ":" in host or host.replace(".", "").isdigit()


def _host_of(url: str) -> str | None:
    parsed = parse_url(url)
    return parsed.host if parsed else None
