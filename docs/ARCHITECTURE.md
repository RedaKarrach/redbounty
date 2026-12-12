# Architecture

redbounty is one Python package and one SQLite file. It has one runtime
dependency (Typer) and opens no network connection of its own: all traffic
comes from the five external tools it starts.

## Data flow

```
scope.txt ──parse_scope_text──► Scope(in_scope, out_of_scope) ──to_json──► programs.scope_json
                                                                               │
                                                             load_gate ◄───────┘
                                                                 │
                                                             ScopeGate
                                                                 │ enforce / partition
        ┌────────────────────────────────────────────────────────┤
        │                                                        ▼
  --target, scope-listed hosts, known subdomains         ScopedHost / ScopedDomain
        │                                                        │
        ▼                                                        ▼
  ReconPipeline ── subfinder_argv(ScopedDomain) ──► subfinder ──► names ──► gate.partition
        │                                                                      │ cleared
        ├── _targets("httpx")  ──► httpx  ──► live base URLs   (host must be a cleared input)
        ├── _targets("katana") ──► katana ──► endpoints, params          "
        ├── _targets("gau")    ──► gau    ──► archived URLs, params      "
        └── _targets("nuclei") ──► nuclei ──► hits ──► findings (status idea)
                                                                 │
                                           Store (SQLite) ◄──────┘
                                                 │
                                    diff_run: first_seen / gone_at windows
```

## Modules

| Module | Responsibility |
|---|---|
| `scope.py` | `normalize_host`, `parse_rule`, `parse_scope_text`, `Scope.check`, and `ScopeGate`. `ScopedHost` and `ScopedDomain` can only be constructed by the gate; functions that hand a host to a tool take those types, not strings. |
| `recon.py` | `detect_tools`, the five `*_argv` command builders, the output parsers, `SubprocessRunner` (real processes) and `CannedRunner` (recorded output, for the demo and the tests), `risky_tool_settings`, and `ReconPipeline`. |
| `store.py` | The `Store` class: schema migrations keyed on `PRAGMA user_version`, and every query. Nothing else contains SQL. |
| `diff.py` | `diff_run`: which assets a run saw first, and which it flagged as gone. |
| `findings.py` | The status lifecycle, CWE normalisation, and de-duplication of scanner hits. |
| `demo.py` | The sample program and its two recorded scans. |
| `cli.py` | The Typer commands and all terminal output. |
| `logs.py`, `config.py` | JSON-lines logging; where the state folder is. |

## The pipeline, stage by stage

1. **Hosts.** The run starts from the hosts the scope names outright, plus,
   for each in-scope wildcard that is not swallowed by an out-of-scope one,
   what subfinder returns for its base domain. Everything subfinder returns
   goes through `ScopeGate.partition`; refused names are counted and dropped.
   Subdomains known from earlier runs are re-checked against the current
   scope before they are used again.
2. **Probe.** httpx gets the cleared hosts and reports which answer over
   HTTP(S). Only base URLs whose host was in the input are kept.
3. **Crawl.** katana crawls the live base URLs with `-fs fqdn`, so it stays on
   the exact hostname. Paths become `endpoint` assets, query parameter names
   become `param` assets. Static files (images, fonts, CSS, media) are skipped.
4. **Archive.** gau asks public archives which URLs they hold for the cleared
   hostnames. This sends nothing to the target.
5. **Detect.** nuclei runs against the live base URLs. Each hit becomes a
   finding in status `idea`, identified by template, matcher and base URL, so
   the same hit on a later run adds a note instead of a second finding.

`ReconPipeline._targets` is the single place where a target list is written.
It calls the gate on every line and writes the gate's canonical form.

A run is bracketed by a `scans` row with `tool = 'pipeline'`; each stage has
its own row. A stage that fails (the tool is missing, exits non-zero or runs
past the timeout) marks the run `failed` but does not stop later stages, and
whatever it printed is still parsed and stored.

## Schema

```
programs     id, name (unique, case-insensitive), platform, scope_json,
             rate_limit, concurrency, created_at
assets       id, program_id, type, value, source, first_seen, last_seen,
             status, gone_at            unique (program_id, type, value)
             type   in subdomain | host | url | endpoint | param
             status in active | gone
scans        id, program_id, tool, started_at, finished_at, raw_path, status
             status in running | completed | failed | refused
findings     id, program_id, asset_id, title, severity, cwe, status, notes,
             created_at, dedup_key      unique (program_id, dedup_key)
             status in idea | testing | confirmed | reported | duplicate | invalid
triage_runs  id, program_id, input_summary, model_output, created_at
```

Timestamps are fixed-width ISO 8601 in UTC, so comparing the strings compares
the times. `Store.now()` never returns the same value twice and never returns
one older than what is already stored, which keeps a run's window well
defined on coarse or misbehaving clocks.

## Change detection

An asset is **new** in a run when its `first_seen` lies between that run's
start and the next run's start. Seeing it again only moves `last_seen`.

An asset is **gone** when a run flags it: `status = 'gone'`, `gone_at` set.
Seeing it again clears both. The rules for flagging are in
`ReconPipeline._mark_gone` and in the README.

## Tests

`pytest` runs without network access and without the five tools. The pipeline
is driven through `CannedRunner`, which records every command line, target
file and standard input it was given; tests assert that no out-of-scope host
appears in any of them. One test starts a real process tree to check that a
timeout stops it.
