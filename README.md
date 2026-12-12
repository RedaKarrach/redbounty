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
| Storage (`store.py`): SQLite, WAL, migrations | done |
| Scope parsing and scope gate (`scope.py`) | done |
| `rp program add/list`, `rp scope show/check` | done |
| Recon pipeline, diff, finding tracker (rest of v1) | not started |
| Triage (v2), report drafter (v3), dashboard (v4) | not started |

## Install

Requires Python 3.11 or newer.

```
python -m venv .venv
.venv\Scripts\activate        # Windows; use `source .venv/bin/activate` elsewhere
pip install -e ".[dev]"
pytest
```

State lives in `~/.reconpilot/` (`reconpilot.db`, `reconpilot.log`). Set
`RECONPILOT_HOME` to move it, or pass `--db` / set `RECONPILOT_DB` for the
database alone. Nothing leaves the machine.

## Usage

```
rp program add --name acme --scope-file examples/scope.sample.txt
rp program list
rp scope show acme
rp scope check acme api.example.com https://admin.example.com/login evil.test
```

`rp scope check` runs targets through the same gate the active commands use
and sends no traffic. It exits 0 if every target is cleared and 3 if any is
refused. Exit codes: 0 success, 1 error, 2 usage error, 3 scope refusal.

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

`ScopeGate.enforce()` returns a `ScopedHost`. That type can only be created by
the gate, and the tool runners will accept nothing else, so a hostname cannot
reach a subprocess as a bare string. `ScopeGate.partition()` applies the same
check to batches, which is how discovered subdomains are filtered before any
later stage sees them.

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

## Data model

SQLite, one file, WAL mode, foreign keys on. Schema changes are append-only
migrations keyed by `PRAGMA user_version`.

- `programs(id, name, platform, scope_json, rate_limit, concurrency, created_at)`
- `assets(id, program_id, type, value, source, first_seen, last_seen, status)`
- `scans(id, program_id, tool, started_at, finished_at, raw_path, status)`
- `findings(id, program_id, asset_id, title, severity, cwe, status, notes, created_at)`
- `triage_runs(id, program_id, input_summary, model_output, created_at)`

`rate_limit` is requests per second and `concurrency` is the connection cap;
both are per program.

## Layout

```
src/reconpilot/
  store.py    SQLite access layer and migrations
  scope.py    scope parsing, host matching, the gate
  cli.py      Typer commands
  logs.py     JSON-lines logging
  config.py   local paths
tests/        pytest suites
examples/     sample scope file (reserved example domains only)
```
