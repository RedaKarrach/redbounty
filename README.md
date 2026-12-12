# reconpilot

A personal CLI (`rp`) for the repetitive, non-destructive parts of bug-bounty
work on programs you are authorized to test: recon orchestration, change
detection between scans, and finding tracking. Every command that touches a
target passes through a scope gate first.

reconpilot does not exploit anything. It collects and organises; confirming
and reporting a finding stays a manual step.

## Authorized use only

Use this tool only against assets that a program has explicitly placed in
scope, under that program's rules, and within its rate limits. You are
responsible for the scope file you give it: reconpilot enforces the scope you
enter, it cannot tell you whether that scope is correct. Scanning systems you
do not have permission to test is illegal in most jurisdictions.

## Status

| Part | State |
| --- | --- |
| Storage, scope gate | done |
| Recon pipeline, diff, finding tracker (v1) | done; see the note below |
| Triage (v2), report drafter (v3), dashboard (v4) | not started |

The pipeline is tested end to end with canned tool output, and the command
lines were checked against each tool's published usage. It has not yet been
run against the real binaries. Expect to adjust a flag or an output field on
the first real run; the command lines live in five small `*_argv` functions
and the parsers next to them in `recon.py`.

## Install

Requires Python 3.11 or newer.

```
python -m venv .venv
.venv\Scripts\activate        # Windows; use `source .venv/bin/activate` elsewhere
pip install -e ".[dev]"
pytest
```

The recon stages call these binaries, which you install yourself:
[subfinder](https://github.com/projectdiscovery/subfinder),
[httpx](https://github.com/projectdiscovery/httpx),
[katana](https://github.com/projectdiscovery/katana),
[nuclei](https://github.com/projectdiscovery/nuclei) and
[gau](https://github.com/lc/gau). `rp doctor` reports which are present.
The Python package `httpx` installs a different program under the same name;
`rp doctor` flags it if that is the one on your PATH.

State lives in `~/.reconpilot/`: `reconpilot.db`, `reconpilot.log` and
`raw/<program>/run-N/` with each tool's target list and raw output. Set
`RECONPILOT_HOME` to move it, or `--db` / `RECONPILOT_DB` for the database
alone.

## Try it without a target

```
rp demo          # sample program + two mocked scans; starts no tool, sends nothing
rp diff demo     # what the second scan found that the first had not
```

## Usage

```
rp program add --name acme --scope-file examples/scope.sample.txt --rate-limit 5 --concurrency 5
rp scope check acme api.example.com https://admin.example.com/login

rp doctor
rp recon run acme                               # full pipeline
rp recon run acme --target api.example.com      # one in-scope host only
rp recon run acme --tools httpx,nuclei --severity medium,high,critical

rp diff acme                                    # new since the previous run
rp diff acme --type endpoint --gone

rp finding add acme --title "IDOR on /v1/orders" --severity high --cwe 639
rp finding update 3 --status testing --note "ids are sequential"
rp finding list acme --status confirmed
rp finding show 3
```

Exit codes: 0 success, 1 error (including a failed stage), 2 usage error,
3 scope refusal.

### Scope file

One entry per line. `#` starts a comment.

```
[in-scope]
*.example.com        # every subdomain, any depth - but not example.com
example.com          # the apex must be listed on its own
203.0.113.0/24       # CIDR block
198.51.100.7         # single address

[out-of-scope]
admin.example.com
*.corp.example.com
```

A leading `!` or `-` also marks an entry out of scope, with or without
section headers. URLs are accepted and reduced to their host.

## The scope gate

Rules, in order:

1. The target must reduce to one unambiguous host. Input with whitespace,
   control characters, backslashes, malformed ports, or numeric IPv4
   shorthand (`127.1`, `2130706433`) is refused rather than interpreted.
2. A matching out-of-scope rule always wins, whatever the order in the file.
3. Otherwise a matching in-scope rule is required.
4. No match means refusal.

There is no flag, environment variable or config key that skips the gate, and
a test asserts that no CLI option resembling one exists. Refusals are written
to `reconpilot.log` as JSON lines (`"event": "scope.refused"`) and the command
exits non-zero.

Deliberate limits, all of which fail closed:

- Matching is host-level. A path-scoped entry (`example.com/app`) is rejected
  when the scope file is loaded instead of being silently widened to the
  whole host.
- Only a leading `*.` wildcard is supported. `*`, `*.com`, `api-*.example.com`
  and `0.0.0.0/0` are rejected.
- Rules are literal: excluding `admin.example.com` does not exclude
  `x.admin.example.com`. Add `*.admin.example.com` if the program means both.
- There is no public-suffix list, so `*.co.uk` is accepted. Do not write it.
- The gate checks names, not DNS. An in-scope name that resolves to
  third-party infrastructure is still cleared; check program rules on that.

## The recon pipeline

`rp recon run` first checks that the selected tools exist, then:

| Stage | Input | Stored as |
| --- | --- | --- |
| subfinder | base domain of each in-scope wildcard | `subdomain` |
| httpx | every cleared host | `host` (`scheme://host[:port]`) |
| katana | live hosts | `endpoint`, `param` |
| gau | cleared hostnames | `url`, `param` |
| nuclei | live hosts | findings in status `idea` |

Endpoints and URLs are stored without their query string; each parameter
name is stored once per path as `path?name`. Images, fonts, stylesheets and
media are not stored.

How scope is held through the run:

- Hosts become targets only as `ScopedHost` values, which only the gate can
  create. Subfinder output goes through the gate before httpx sees it, and
  hosts remembered from earlier runs are re-checked, so tightening a scope
  takes effect on the next run.
- Every line of every target list is checked against the gate again as the
  list is written. The lists are kept (`<tool>.targets.txt`) as a record of
  exactly what each tool was pointed at.
- Tool output is kept only if it concerns a host that was a cleared input of
  that stage. Off-site links from a crawl are dropped and counted.
- `--target` hosts outside scope abort the run with exit code 3 before any
  tool starts.
- subfinder receives the base domain of an in-scope wildcard even when the
  apex itself is not in scope. That is passive enumeration through
  third-party sources; the base domain is never handed to a tool that
  connects to it.
- CIDR ranges are matched but never expanded into targets. Use `--target`
  for specific addresses.

What the tools are and are not allowed to do:

- The program's `rate_limit` (requests per second) and `concurrency` are
  passed to httpx, katana and nuclei on every run.
- httpx does not follow redirects. katana runs with `-fs fqdn`, so a crawl
  stays on the exact hostname it was given; form filling and headless mode
  are left off.
- nuclei runs with `-s info,low,medium,high,critical` by default (narrow it
  with `--severity`), `-etags dos,fuzz,fuzzing,intrusive`, `-ni` (no
  interactsh, so no OAST templates and nothing sent to a callback server)
  and `-dr` (no redirects). `-dast`, `-headless`, `-code` and `-itags` are
  never passed, and the command builder refuses to emit them.
- A nuclei hit is a lead, not a result. It is filed as an `idea` with a note
  saying it is unverified, once; marking it `invalid` keeps it from coming
  back on the next scan.

subfinder and gau work by querying third-party services about the domain.
The ProjectDiscovery tools run with their update check off (`-duc`). Apart
from those lookups and the traffic to in-scope hosts, nothing leaves the
machine.

## Diff

An asset is NEW in the run where it was first seen, and never again. `rp diff <program>` compares the latest run with the
one before it; `--run N` does the same for an older run. The first run of a
program is reported as a baseline. Assets that a completed stage no longer
returns are marked `gone` and counted (`--gone` lists them); they become
active again, without being reported as new, if they reappear.

## Findings

Status lifecycle: `idea -> testing -> confirmed -> reported`, with
`duplicate` and `invalid` reachable from anywhere and reversible. The one
firm rule is that `reported` requires `confirmed` first. Notes are appended
with a timestamp, and every status change is logged in the notes.

## Data model

SQLite, one file, WAL mode, foreign keys on. Schema changes are append-only
migrations keyed by `PRAGMA user_version`.

- `programs(id, name, platform, scope_json, rate_limit, concurrency, created_at)`
- `assets(id, program_id, type, value, source, first_seen, last_seen, status)`
- `scans(id, program_id, tool, started_at, finished_at, raw_path, status)`
- `findings(id, program_id, asset_id, title, severity, cwe, status, notes, created_at)`
- `triage_runs(id, program_id, input_summary, model_output, created_at)`

Each tool invocation is one `scans` row; a row with `tool = 'pipeline'`
brackets the whole run and is what diff uses, so run ids are not consecutive.

## Layout

```
src/reconpilot/
  store.py     SQLite access layer and migrations
  scope.py     scope parsing, host matching, the gate
  recon.py     tool detection, command lines, parsers, the pipeline
  diff.py      new and gone assets between runs
  findings.py  finding tracker and status lifecycle
  demo.py      sample program and canned scans
  cli.py       Typer commands
  logs.py      JSON-lines logging
  config.py    local paths
tests/         pytest suites
examples/      sample scope file (reserved example domains only)
```
