# Changelog

All notable changes to redbounty. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may
change the command line or the database schema.

## [Unreleased]

## [0.1.0] - 2026-12-12

First release.

### Added

- The scope gate: exact hosts, `*.domain` wildcards, IP addresses and CIDR
  blocks; out-of-scope rules win; anything unmatched or unparseable is
  refused, logged, and ends the command with exit code 3. No flag skips it.
- A scope file parser that stops on any line it does not fully understand
  (an unknown heading, a typographic dash, a port or a path on an inclusion)
  instead of guessing, and warns about exclusions that overlap nothing.
- The recon pipeline: subfinder, httpx, katana, gau and nuclei as
  subprocesses, each given only targets the gate cleared, with the program's
  rate limit and concurrency cap. nuclei runs detection templates only.
- A check of the tools' own config files before a run, so a local setting
  cannot switch redirects, headless mode or extra targets back on.
- `redbounty diff`: what is new since the previous run, and what is no longer
  seen.
- The finding tracker, with a lifecycle in which `reported` is reachable only
  from `confirmed`.
- `redbounty scope lint` and a GitHub Action that check a target list against
  a scope file in CI, without a database and without sending traffic.
- `redbounty demo`: a sample program seeded from canned tool output, to try
  the diff without a target.
- `redbounty doctor`: reports which of the five tools are installed, and
  recognises the Python `httpx` client when it shadows ProjectDiscovery's.
