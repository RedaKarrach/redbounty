"""Rebuild docs/walkthrough.html and docs/assets/demo.gif from real runs of redbounty.

    pip install -e ".[docs]"
    python docs/build.py

Every command shown on the site and in the GIF is run here, in a throwaway
folder, against the sample scope and the recorded scans that `redbounty demo`
ships with. Nothing is typed in by hand, and nothing touches the network.
"""

from __future__ import annotations

import html
import json
import os
import shutil
import sys
import tempfile
import textwrap
from dataclasses import dataclass
from pathlib import Path

from typer.testing import CliRunner

DOCS = Path(__file__).resolve().parent
ROOT = DOCS.parent
sys.path.insert(0, str(DOCS))

from termgif import Scene, build, cut_before, parse_ansi  # noqa: E402

from redbounty import __version__  # noqa: E402
from redbounty.cli import app  # noqa: E402
from redbounty.logs import configure_logging  # noqa: E402

# An en dash in front of the exclusion, as copied from a web page.
PASTED = "in-scope:\n*.example.com\nout-of-scope:\n\u2013admin.example.com\napi.example.com:8443\n"
OUTSIDE = "app.example.com\nhttps://api.example.com/v1/users\nadmin.example.com\n"


@dataclass
class Run:
    cmd: str
    out: str
    code: int


def capture() -> dict[str, Run]:
    """Run the walkthrough once and return every command with what it printed."""
    runner = CliRunner()
    runs: dict[str, Run] = {}
    start = Path.cwd()
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        os.environ["REDBOUNTY_HOME"] = "state"
        os.environ.pop("REDBOUNTY_DB", None)
        shutil.copy(ROOT / "examples" / "scope.sample.txt", "scope.txt")
        Path("pasted.txt").write_text(PASTED, encoding="utf-8")
        Path("targets.txt").write_text(OUTSIDE, encoding="utf-8")

        def run(name: str, *args: str) -> None:
            result = runner.invoke(app, list(args), color=True)
            shown = " ".join(f'"{a}"' if " " in a else a for a in args)
            runs[name] = Run(f"redbounty {shown}", result.output.rstrip(), result.exit_code)

        try:
            run("add", "program", "add", "--name", "acme", "--scope-file", "scope.txt")
            run(
                "check", "scope", "check", "acme",
                "app.example.com", "admin.example.com", "example.org", "127.1",
            )  # fmt: skip
            run("pasted", "scope", "lint", "pasted.txt")
            run("demo", "demo")
            run("diff", "diff", "demo")
            run("findings", "finding", "list", "demo")
            run("reported", "finding", "update", "2", "--status", "reported")
            run("lint", "scope", "lint", "scope.txt", "--targets", "targets.txt")
        finally:
            configure_logging(None)  # release the log file before the folder goes
            os.chdir(start)
    return runs


# -- the GIF -----------------------------------------------------------------

GIF_COLUMNS = 106
SCENES = [
    # (run, window title, hold frames, cut the output before this line)
    ("check", "redbounty: every target goes through the gate first", 26, None),
    ("demo", "redbounty: a run, stage by stage", 22, "raw output:"),
    ("diff", "redbounty: what is new since the last scan", 34, None),
    ("reported", "redbounty: reported only after confirmed", 22, None),
]


def render_gif(runs: dict[str, Run], out: Path) -> None:
    scenes = []
    for name, title, hold, before in SCENES:
        run = runs[name]
        text = cut_before(run.out, before) if before else run.out
        # Break long lines at a space; the GIF helper would cut them mid-word.
        text = "\n".join(
            textwrap.fill(line, GIF_COLUMNS, subsequent_indent="  ", break_on_hyphens=False)
            if len(line) > GIF_COLUMNS
            else line
            for line in text.splitlines()
        )
        scenes.append(Scene(title, run.cmd, text, hold=hold))
    build(scenes, out, wrap=GIF_COLUMNS + 4)


# -- the site ----------------------------------------------------------------

STEPS = [
    (
        "check",
        "Is this host mine to touch?",
        "Every command that sends traffic asks the gate first. A host passes only if an "
        "in-scope rule matches and no out-of-scope rule does. <code>127.1</code> is refused "
        "for another reason: a resolver reads it as 127.0.0.1, and the gate does not guess. "
        "The command ended with exit code <b>{code}</b>, and each refusal is a line in the log.",
        None,
    ),
    (
        "pasted",
        "What if I paste the scope straight from the program page?",
        "Headings with a colon, an en dash in front of an exclusion, a port on an entry. A "
        "looser parser would turn each of these into a rule you did not mean, and the first "
        "two would put <code>admin.example.com</code> <b>in</b> scope. redbounty stores a "
        "scope exactly as wide as it was written, or not at all.",
        None,
    ),
    (
        "demo",
        "What does a run do?",
        "Five tools, one after another, each given only hosts the gate cleared, at the "
        "program's rate limit. subfinder came back with three names that are not in scope; "
        "they were refused and never reached httpx. This run is the built-in demo: recorded "
        "output for example.com, no tool started, nothing sent.",
        "raw output:",
    ),
    (
        "diff",
        "What changed since last time?",
        "The second scan found a subdomain the first one did not have, and everything that "
        "hangs off it. On a program you scan every week, this list is where you start.",
        None,
    ),
    (
        "findings",
        "What did the scanner flag?",
        "nuclei hits are filed as <b>ideas</b>: leads to check by hand, not findings. nuclei "
        "runs detection templates only: no fuzzing, no DoS, no intrusive tags, no headless "
        "browser.",
        None,
    ),
    (
        "reported",
        "Can I mark one reported right away?",
        "No. <code>reported</code> is reachable only from <code>confirmed</code>. redbounty "
        "finds and ranks; confirming and reporting is yours.",
        None,
    ),
    (
        "lint",
        "Can CI hold my target lists to the scope?",
        "<code>scope lint</code> needs no database and sends nothing, so it runs anywhere. "
        "The GitHub Action wraps it: the job fails with exit code <b>{code}</b> when a "
        "target is out of scope.",
        None,
    ),
]


def to_html(ansi: str) -> str:
    lines = []
    for row in parse_ansi(ansi):
        parts = []
        for text, (r, g, b), bold in row:
            style = f"color:rgb({r},{g},{b})" + (";font-weight:600" if bold else "")
            parts.append(f'<span style="{style}">{html.escape(text)}</span>')
        lines.append("".join(parts))
    return "\n".join(lines)


def render_site(runs: dict[str, Run], out: Path) -> None:
    steps = []
    for name, question, say, before in STEPS:
        run = runs[name]
        text = cut_before(run.out, before) if before else run.out
        steps.append(
            {
                "q": question,
                "cmd": run.cmd,
                "out": to_html(text),
                "say": say.format(code=run.code),
            }
        )
    page = (DOCS / "index.template.html").read_text(encoding="utf-8")
    page = page.replace("__VERSION__", __version__)
    page = page.replace("__STEPS__", json.dumps(steps, ensure_ascii=False).replace("</", "<\\/"))
    out.write_text(page, encoding="utf-8", newline="\n")
    print(f"wrote {out}: {len(steps)} steps, {out.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    captured = capture()
    render_site(captured, DOCS / "walkthrough.html")
    render_gif(captured, DOCS / "assets" / "demo.gif")
