"""Sample program and mocked scans, so `redbounty diff` can be tried with no live target.

The demo drives the real pipeline (scope gate, parsers, storage, diff) with a
:class:`~redbounty.recon.CannedRunner` in place of the binaries. No process
is started and no packet leaves the machine. Every name is a reserved example
domain (RFC 2606); the "hits" are invented.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Final

from redbounty.recon import CannedRunner, ReconPipeline, RunReport
from redbounty.scope import ScopeGate, parse_scope_text
from redbounty.store import NotFoundError, Store

DEMO_PROGRAM: Final = "demo"

DEMO_SCOPE: Final = """\
[in-scope]
*.example.com
example.com

[out-of-scope]
admin.example.com
*.corp.example.com
"""


def _jsonl(*records: dict[str, object]) -> str:
    return "".join(json.dumps(record) + "\n" for record in records)


def _nuclei(
    template: str, name: str, severity: str, at: str, cwe: str | None = None
) -> dict[str, object]:
    info: dict[str, object] = {"name": name, "severity": severity}
    if cwe:
        info["classification"] = {"cwe-id": [cwe]}
    return {"template-id": template, "info": info, "matched-at": at, "host": at}


# The first scan: a baseline. It deliberately contains hosts the gate must drop.
_SCAN_1: Final[dict[str, str]] = {
    "subfinder": (
        "www.example.com\n"
        "api.example.com\n"
        "admin.example.com\n"  # excluded by name
        "vpn.corp.example.com\n"  # excluded by wildcard
        "cdn.example-partner.net\n"  # never in scope
    ),
    "httpx": _jsonl(
        {"url": "https://www.example.com", "status_code": 200, "title": "Example"},
        {"url": "https://api.example.com", "status_code": 401},
    ),
    "katana": (
        "https://www.example.com/\n"
        "https://www.example.com/login\n"
        "https://www.example.com/search?q=shoes&page=2\n"
        "https://www.example.com/static/logo.png\n"  # static, not stored
        "https://api.example.com/v1/users?id=1001\n"
        "https://admin.example.com/panel\n"  # off-host link, dropped
    ),
    "gau": ("https://www.example.com/old/profile.php?user=7\nhttps://api.example.com/v1/status\n"),
    "nuclei": _jsonl(
        _nuclei("tech-detect", "Technology Detection", "info", "https://www.example.com"),
    ),
}

# The second scan: everything from the first, plus what changed since.
_SCAN_2: Final[dict[str, str]] = {
    "subfinder": _SCAN_1["subfinder"] + "staging.example.com\n",
    "httpx": _SCAN_1["httpx"] + _jsonl({"url": "https://staging.example.com", "status_code": 200}),
    "katana": _SCAN_1["katana"]
    + (
        "https://staging.example.com/\n"
        "https://staging.example.com/debug?token=abc&verbose=1\n"
        "https://api.example.com/v2/export?format=csv&callback=cb\n"
    ),
    "gau": _SCAN_1["gau"] + "https://staging.example.com/backup/\n",
    "nuclei": _SCAN_1["nuclei"]
    + _jsonl(
        _nuclei(
            "git-config",
            "Git Config File Exposure",
            "medium",
            "https://staging.example.com/.git/config",
            "CWE-200",
        ),
    ),
}

DEMO_SCANS: Final = (_SCAN_1, _SCAN_2)


class DemoExists(Exception):
    """The demo program is already in the database."""


def seed_demo(store: Store, raw_root: Path) -> list[RunReport]:
    """Create the demo program and replay two mocked scans against it."""
    try:
        store.get_program(DEMO_PROGRAM)
    except NotFoundError:
        pass
    else:
        raise DemoExists(f"program {DEMO_PROGRAM!r} already exists")
    scope = parse_scope_text(DEMO_SCOPE)
    program = store.add_program(DEMO_PROGRAM, scope.to_json(), platform="demo")
    gate = ScopeGate(program.name, scope)
    return [
        ReconPipeline(store, program, gate, CannedRunner(outputs), raw_root).run()
        for outputs in DEMO_SCANS
    ]
