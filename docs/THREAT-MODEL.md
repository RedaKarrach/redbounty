# Threat model

redbounty points scanners at systems its user does not own. The harm it has
to prevent is traffic to a host the program did not invite testing on, and
activity that goes beyond finding and into attacking.

## What must hold

1. **No tool is given a target the gate did not clear.** Not on its command
   line, not in a target file, not on standard input.
2. **The gate clears a host only when an in-scope rule matches it and no
   out-of-scope rule does.** Everything else is refused: no match, a host it
   cannot parse, an ambiguous spelling.
3. **No option turns the gate off.** There is no `--force`, no environment
   variable, no "trust me" mode. A test walks every command and fails if an
   option with such a name appears.
4. **A scope file is stored exactly as wide as it was written, or not at
   all.** A line the parser does not fully understand is an error.
5. **What a tool reports cannot widen the run.** Output about a host that was
   not a cleared input of that stage is dropped.
6. **nuclei detects; it does not attack.** No fuzzing, DAST, headless or code
   templates, no DoS or intrusive tags, no out-of-band callbacks, and always
   the program's rate limit.
7. **Every refusal is logged**, and the command exits with code 3.
8. **Input is data.** Hostnames, URLs, tool output and scope files are never
   run, never passed through a shell, and reach SQL only as bound parameters.

## Who and what it defends against

**The user's own mistakes.** This is the main case: a typo in a target, a
target list pasted from the wrong program, a scope file copied from a web
page with headings and bullets in it, a wildcard that is too broad. The gate,
the strict parser and the echo of parsed rules are for this.

**Hostile or sloppy data coming back from the internet.** Passive sources
return names that are not under the domain asked for. Pages link off-site.
Archives hold URLs with anything in them. A target's own responses can try to
steer a crawler. Rule 5 covers this: such data can be stored only if it is
about a cleared host, and it can never become a target without passing the
gate itself.

**Spellings that mean different hosts to different programs.** `127.1`,
`2130706433` and `0x7f000001` are all 127.0.0.1 to a resolver and none of
them looks like it. A full stop written as a look-alike character, a
zero-width space, an IPv6 zone id, userinfo in front of the host, a backslash:
each has been used to get one parser to approve what another parser then
visits. The gate reduces every input to one canonical host and refuses the
ones that are ambiguous, and the target file gets the canonical form.

**The tools' own configuration.** A setting in `~/.config/httpx/config.yaml`
could switch redirect-following back on. `recon run` reads those files first
and stops if a known risky setting is active.

## What it does not defend against

- **A wrong scope file.** redbounty enforces what you wrote. It cannot read
  the program's policy for you.
- **DNS.** The gate compares names; it does not resolve them. An in-scope name
  that points at a third party's server (a CDN, a SaaS host, a dangling
  record) is still cleared. Programs usually say how they want those treated.
- **Scope by path, port or protocol.** Rules are host-level. Such entries are
  refused as inclusions so they cannot be silently widened; keeping to them is
  on you.
- **The tools themselves.** redbounty chooses the flags. It trusts the five
  binaries to honour them, and it runs whatever binary is found under those
  names, or whatever the `REDBOUNTY_<TOOL>` variables point at.
- **Someone with access to your account.** The database, the log and the raw
  output are ordinary files.

## How the rules are held in code

| Rule | Where |
|---|---|
| 1 | `ScopedHost` / `ScopedDomain` can only be made by the gate; `ReconPipeline._targets` re-checks and canonicalises every line it writes. |
| 2 | `Scope.check`: out-of-scope first, then in-scope, else unmatched. |
| 3 | `tests/test_cli.py::test_no_command_exposes_a_scope_bypass_flag`. |
| 4 | `parse_rule`, `parse_scope_text`; `Scope.from_json` fails closed. |
| 5 | Each stage keeps output only for hosts in its cleared input set. |
| 6 | `nuclei_argv`, `NUCLEI_FORBIDDEN_FLAGS`, `NUCLEI_EXCLUDED_TAGS`, `risky_tool_settings`. |
| 7 | `ScopeGate.enforce` logs `scope.refused` before raising. |
| 8 | `subprocess` with an argument list and no shell; `store.py` binds every value. |
