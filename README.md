<p align="center">
  <img src="https://raw.githubusercontent.com/RedaKarrach/redbounty/main/docs/assets/logo-wordmark.png" width="860" alt="Red Bounty: scope-gated recon for authorized bug bounty">
</p>

# redbounty

[![CI](https://github.com/RedaKarrach/redbounty/actions/workflows/ci.yml/badge.svg)](https://github.com/RedaKarrach/redbounty/actions/workflows/ci.yml)

A command line tool for the repetitive half of bug bounty work: recon, spotting
what changed since the last scan, and keeping track of findings. Every host is
checked against the program's scope before any tool is pointed at it. It finds
and ranks; it does not exploit. You confirm and report every finding yourself.

Site: https://redakarrach.github.io/redbounty/

## Check a target list against a scope in CI

Keep a program's scope file and your target lists in a repository, and let the
job fail when a host that is out of scope slips into a list. Nothing is sent
to any target: the action only compares text.

```yaml
name: Scope gate
on: [push, pull_request]

permissions:
  contents: read

jobs:
  scope:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: RedaKarrach/redbounty@v0.1.0
        with:
          scope-file: programs/acme/scope.txt
          targets-file: programs/acme/targets.txt
```

| Input | Default | What it does |
|---|---|---|
| `scope-file` | (required) | Scope file to validate. |
| `targets-file` | empty | One host or URL per line to run through the gate. Empty: only validate the scope file. |
| `python-version` | `3.12` | Python used to run redbounty. |

Output: `exit-code` (0 everything in scope, 1 the scope file is invalid, 3 a
target was refused).

## The gate

```
 scope file ──► rules:  in scope / out of scope
                              │
 target ──► normalise ──► SCOPE GATE ──► refused ──► logged, exit 3, nothing runs
 (host, URL,                  │
  host:port)               cleared
                              │
        subfinder ─► httpx ─► katana ─► gau ─► nuclei
            │          │         │        │       │
            └─ what each tool reports is checked against the cleared hosts ─┐
                                                                            ▼
                                       SQLite: assets, scans, findings
                                                     │
                                   diff: what is new since the last run
```

A host is a target only if an in-scope rule matches it and no out-of-scope
rule does. Anything else, including a name the tool cannot parse, is refused.
There is no flag that skips the check.

<p align="center">
  <img src="https://raw.githubusercontent.com/RedaKarrach/redbounty/main/docs/assets/demo.gif" width="860" alt="redbounty refusing out-of-scope targets, then showing what is new since the last scan">
</p>

## Quick start

### Install

Python 3.11 or later. redbounty is not on PyPI yet; install it from GitHub,
pinned to a release:

```
pip install "git+https://github.com/RedaKarrach/redbounty@v0.1.0"
```

The command is `redbounty`; `rb` is a short alias for it.

The recon stages call five tools that you install yourself:
[subfinder](https://github.com/projectdiscovery/subfinder),
[httpx](https://github.com/projectdiscovery/httpx),
[katana](https://github.com/projectdiscovery/katana),
[gau](https://github.com/lc/gau) and
[nuclei](https://github.com/projectdiscovery/nuclei). redbounty neither
bundles nor reimplements them. `redbounty doctor` says which ones it found:

```
$ redbounty doctor
subfinder  MISSING  -  not found on PATH
httpx      MISSING  -  not found on PATH
katana     MISSING  -  not found on PATH
gau        MISSING  -  not found on PATH
nuclei     MISSING  -  not found on PATH
```

Two different programs are called `httpx`. If the one on your PATH is the
Python HTTP client, `doctor` says so, and redbounty then looks for
`httpx-toolkit` (the name Kali uses). To point at a binary yourself, set
`REDBOUNTY_HTTPX=/path/to/httpx`; the same works for every tool
(`REDBOUNTY_NUCLEI`, and so on).

### Try it without a target

`redbounty demo` seeds a sample program from canned tool output. It starts no
tool and sends no traffic. The second canned scan contains a new subdomain,
so the diff has something to show:

```
$ redbounty demo
seeded program 'demo' from canned tool output (no network activity)

run #1 for demo: completed
  subfinder  completed  2 seen, 2 new, 3 refused (out of scope)
  httpx      completed  2 seen, 2 new
  katana     completed  7 seen, 7 new, 1 dropped (not a cleared host)
  gau        completed  3 seen, 3 new
  nuclei     completed  hits: 1, new findings: 1
new assets: 15   new findings: 1   no longer seen: 0
...

$ redbounty diff demo
demo: run #7 (2026-12-12 14:08 UTC) vs run #1 (2026-12-12 14:08 UTC)
NEW: 10

subdomain (1)
  + staging.example.com  [subfinder]

host (1)
  + https://staging.example.com  [httpx]

url (1)
  + https://staging.example.com/backup/  [gau]

endpoint (3)
  + https://api.example.com/v2/export  [katana]
  + https://staging.example.com/  [katana]
  + https://staging.example.com/debug  [katana]

param (4)
  + https://api.example.com/v2/export?callback  [katana]
  + https://api.example.com/v2/export?format  [katana]
  + https://staging.example.com/debug?token  [katana]
  + https://staging.example.com/debug?verbose  [katana]

25 assets tracked in total
```

Run ids count every stage as well as the run itself, which is why the second
run is #7.

### A real program

Write the program's scope into a file, one entry per line:

```
# scope.txt
[in-scope]
*.example.com
example.com
api.example.org
203.0.113.0/24

[out-of-scope]
admin.example.com
*.corp.example.com
203.0.113.99
```

A leading `!` or `-` also marks one entry as out of scope. `*.example.com`
covers every subdomain but not `example.com` itself, so list the apex too if
it is in scope. `program add` prints the rules as it understood them; read
them once:

```
$ redbounty program add --name acme --scope-file scope.txt --rate-limit 5 --concurrency 5
added program 'acme' (id 1, yeswehack): 4 in-scope, 3 out-of-scope rules; 5 req/s, concurrency 5
in scope:
  *.example.com
  example.com
  api.example.org
  203.0.113.0/24
out of scope:
  admin.example.com
  *.corp.example.com
  203.0.113.99

$ redbounty scope check acme app.example.com https://api.example.com/v1/users admin.example.com example.org 2130706433
ALLOW   app.example.com  (rule *.example.com)
ALLOW   api.example.com  (rule *.example.com)
REFUSE  admin.example.com  (out of scope: matches exclusion admin.example.com)
REFUSE  example.org  (no in-scope rule matches)
REFUSE  2130706433  (invalid target: ambiguous numeric host '2130706433'; use a canonical IP)
3 of 5 target(s) refused

$ redbounty recon run acme
$ redbounty diff acme
```

Exit codes: 0 success, 1 error, 2 wrong usage, 3 the scope gate refused a
target.

## Commands

| Command | What it does |
|---|---|
| `redbounty program add --name X --scope-file F` | Register a program with its scope, rate limit and concurrency cap. |
| `redbounty program list` | List programs. |
| `redbounty scope show X` | Print the stored rules. |
| `redbounty scope check X TARGET...` | Run targets through the gate. Sends nothing. |
| `redbounty scope lint F [--targets T]` | Validate a scope file, and a target list against it, without a database. |
| `redbounty recon run X` | Run the pipeline. `--tools`, `--target`, `--severity`, `--depth`, `--timeout`. |
| `redbounty diff X` | Show what is new since the previous run. `--run`, `--type`, `--gone`. |
| `redbounty finding add\|update\|list\|show` | Track findings through their lifecycle. |
| `redbounty doctor` | Check that the five external tools are installed. |
| `redbounty demo` | Seed the sample program. |

## The scope gate

- **Rules.** An exact host, a `*.domain` wildcard, an IP address or a CIDR
  block.
- **A scope file is never read as wider than it was written.** A line the
  parser does not fully understand stops the import, with its line number,
  instead of becoming a rule:

```
$ redbounty scope lint pasted.txt
error: pasted.txt: invalid scope
line 1: 'in-scope:' is not a full hostname. If this line is a heading, write [in-scope] or [out-of-scope].
line 3: 'out-of-scope:' is not a full hostname. If this line is a heading, write [in-scope] or [out-of-scope].
line 4: character '–' (U+2013) is not allowed in hostname '–admin.example.com' (to mark an entry out of scope, start the line with '!' or '-')
line 5: 'api.example.com:8443' names a port; rules are host-level only, so the host's other ports would be probed too. List the bare host if all of it is in scope.
```

  Also refused: a path-scoped entry (`example.com/api`), a wildcard that is
  not the leading label, a public-suffix wildcard (`*.com`) and a `/0` block.
  An out-of-scope rule that overlaps nothing in scope gets a warning, because
  it is usually a typo.
- **Out of scope wins.** If both an in-scope and an out-of-scope rule match,
  the host is refused.
- **Names are normalised first.** Case, a trailing dot, a port, a URL around
  the host, userinfo, IDN and IPv6 brackets are all reduced to one canonical
  host. Inputs that mean different hosts to different programs are refused
  outright: `127.1`, `2130706433`, `0x7f000001`, IPv6 zone ids, invisible or
  look-alike separator characters, whitespace, control characters, a
  backslash.
- **It fails closed.** No match, an unreadable rule, or a stored scope the
  tool cannot parse all end in a refusal.
- **Three checkpoints in a run.** A host becomes a target only as a value the
  gate created. Every line written to a tool's target file is checked again
  as it is written, and written in the gate's canonical form. And output is
  kept only when it is about a host that was a cleared target of that stage,
  so a redirect or an off-site link cannot add one.
- **Refusals are recorded.** Each one is a JSON line in `redbounty.log`:

```
{"ts": "2026-12-12T14:00:48.301+00:00", "level": "WARNING", "logger": "redbounty.scope", "event": "scope.refused", "program": "acme", "target": "admin.example.com", "host": "admin.example.com", "verdict": "out_of_scope", "rule": "admin.example.com", "reason": "out of scope: matches exclusion admin.example.com"}
```

## The pipeline

Stages run one after another. The program's rate limit and concurrency cap go
to every tool that sends traffic to the target.

| Stage | Tool | Run as | Stored as |
|---|---|---|---|
| Enumerate | subfinder | `-silent -duc -d <root>`, once per in-scope wildcard. Passive. | `subdomain` |
| Probe | httpx | `-silent -duc -json -l <file> -rl R -t C`. Redirects are not followed. | `host` |
| Crawl | katana | `-silent -duc -list <file> -d 2 -fs fqdn -rl R -c C -p 1`. Stays on the exact hostname. | `endpoint`, `param` |
| Archive | gau | hosts on stdin, `--threads C`, no `--subs`. Passive. | `url`, `param` |
| Detect | nuclei | `-silent -duc -jsonl -l <file> -s info,low,medium,high,critical -etags dos,fuzz,fuzzing,intrusive -ni -dr -rl R -c C -bs 1` | findings in status `idea` |

nuclei is the only stage that looks for weaknesses, and it is held to
detection: no DoS, fuzzing or intrusive tags, no DAST, headless or code
templates, no out-of-band callbacks (`-ni`), no redirects (`-dr`). The command
builder refuses to produce a command line with `-dast`, `-fuzz`, `-headless`,
`-code`, `-itags` or `-fr` in it, and a test holds it to that.

The ProjectDiscovery tools also read their own config file
(`~/.config/<tool>/config.yaml`). If one of them turns on something the
command line relies on being off (following redirects, headless mode, extra
targets, included tags), `recon run` names the file and the setting and starts
nothing.

A tool that runs past `--timeout` is stopped together with anything it
started; what it had printed is kept and the stage is marked failed. Each
tool's raw output and the exact target list it was given are kept under
`raw/<program>-<id>/run-NNNNN/`.

## What changed since the last run

`redbounty diff` lists the assets first seen during a run: subdomains, live
hosts, endpoints, archived URLs and parameter names. That is where to look
first on a program you scan regularly.

It also reports what is no longer seen, conservatively. A host is marked gone
when httpx ran to the end and got no answer from it. A subdomain is marked
gone only when subfinder stopped listing it and it did not answer either,
because passive sources drop names at random. Endpoints, URLs and parameters
are never marked gone: crawl coverage changes from run to run.

## Findings

```
$ redbounty finding list demo
  id  status    severity cwe      program      title
   1  idea      info     -        demo         Technology Detection [tech-detect] on https://www.example.com
   2  idea      medium   CWE-200  demo         Git Config File Exposure [git-config] on https://staging.example.com

$ redbounty finding update 2 --status reported
error: cannot move a finding from 'idea' to 'reported'; from 'idea' it can go to: confirmed, duplicate, invalid, testing

$ redbounty finding update 2 --status testing --note "Reproduced by hand in the browser."
finding #2 is now [testing, medium] Git Config File Exposure [git-config] on https://staging.example.com
```

Statuses: `idea`, `testing`, `confirmed`, `reported`, `duplicate`, `invalid`.
A scanner hit starts as an `idea` and says so in its first note. `reported` is
reachable only from `confirmed`, by no other route: the tool will not let a
finding be marked reported before a person confirmed it. Notes are appended
with a date, never replaced. A hit you marked `invalid` or `duplicate` does
not come back on the next scan, even if you renamed it.

## Where things are kept

Everything is local, in one folder: `~/.redbounty` by default, or
`REDBOUNTY_HOME`.

| Path | Holds |
|---|---|
| `redbounty.db` | SQLite, WAL mode: `programs`, `assets`, `scans`, `findings`, `triage_runs`. `--db` or `REDBOUNTY_DB` selects another file. |
| `redbounty.log` | JSON lines: every run, stage, tool command line and scope refusal. |
| `raw/` | Raw tool output and target lists, one folder per run. |

redbounty itself opens no network connection. The five tools do, toward the
hosts the gate cleared, and subfinder and gau query third-party sources about
them.

## Limits

- **The pipeline has been tested against recorded tool output, not against
  every release of the five tools.** Command lines follow each tool's
  documentation. Before a long run, try `redbounty recon run X --target
  one.host.example` and read the raw output folder.
- **The gate works on hostnames and addresses.** It does not resolve DNS, so a
  name that is in scope and points at someone else's server is still cleared.
  A program that scopes by path, port or protocol needs you to keep to that
  yourself; the scope file will not accept such an entry as an inclusion.
- **CIDR ranges are not expanded.** An address inside one is scanned when you
  name it with `--target`.
- **The check of the tools' config files knows a fixed list of settings.** It
  is a second line, not a guarantee about every option a tool has.
- **nuclei hits are leads.** Templates produce false positives. Nothing is a
  finding until you have reproduced it.
- **One run per program at a time.**

## Architecture

One Python package, one SQLite file:

- `redbounty/scope.py`: rule parsing, host normalisation, the gate.
- `redbounty/recon.py`: tool detection, command lines, output parsing, the
  pipeline.
- `redbounty/store.py`: the SQLite store and its migrations.
- `redbounty/diff.py`: what a run added and what it no longer saw.
- `redbounty/findings.py`: the finding lifecycle.
- `redbounty/cli.py`: the commands.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the data flow and the schema.

## Ethics and legal

- **Authorization.** Use redbounty only on programs that have invited testing
  and only on the assets they list. The scope file is your statement of what
  you are allowed to touch; the tool holds you to it, and it cannot know
  whether the file is right.
- **The program's rules come first.** Set `--rate-limit` and `--concurrency`
  to what the program allows. Some programs forbid automated scanning
  entirely; then do not run the pipeline there.
- **No exploitation.** redbounty does not attack, brute-force, fuzz or
  exfiltrate, and it will not be extended to. Confirming a lead is manual
  work, done within the program's rules.
- **Your data stays with you.** Nothing is uploaded. Assets and findings can
  be sensitive: protect the state folder like any other engagement notes.

Report vulnerabilities in redbounty as described in [SECURITY.md](SECURITY.md).

## Roadmap

- `redbounty triage`: send the new assets and scanner hits of a run to a
  language model for a ranked list of what to look at first, with likely
  false positives flagged. Read-only analysis of collected output; it will
  never start a tool.
- `redbounty report draft <finding>`: a report skeleton in YesWeHack's layout
  (title, CVSS v3.1 vector and score, affected asset, steps, impact,
  remediation) for a confirmed finding.
- A local, read-only web view of assets, diffs and findings.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the parts fit, and the schema
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): what the gate must hold against
- [docs/DECISIONS.md](docs/DECISIONS.md): design choices and why
- [SECURITY.md](SECURITY.md): reporting a vulnerability in redbounty
- [CHANGELOG.md](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
