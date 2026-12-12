# Security policy

redbounty sends real traffic at other people's systems on your behalf, and
the one thing it promises is that it only does so inside the scope you gave
it. A bug that breaks that promise is a security bug. This page is about
vulnerabilities in redbounty itself. For what the gate is meant to hold
against, read [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |
| older | no |

Fixes go into the latest release only.

## Reporting a vulnerability

Report it privately through GitHub:
[Report a vulnerability](https://github.com/RedaKarrach/redbounty/security/advisories/new)
(the Security tab of the repository). Please do not open a public issue or
pull request for it.

Include what you can of:

- the redbounty version (`redbounty --version`) and your operating system;
- the scope file and the input that trigger the problem, with real program
  names replaced;
- what happened, and what should have happened.

redbounty is maintained by one person. I aim to acknowledge a report within
7 days and to agree on a disclosure date with you once the problem is
confirmed. You will be credited in the advisory and the changelog unless you
ask not to be.

## What counts

Anything that breaks a rule in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md),
for example:

- an input the gate clears although no in-scope rule covers it, or although
  an out-of-scope rule does;
- a scope file that is accepted and stored as wider than what was written;
- a line reaching a tool's target file, command line or standard input
  without having passed the gate;
- tool output about a host that was not a cleared target being stored as an
  asset or a finding, or being used as a target by a later stage;
- a way to make redbounty run nuclei with fuzzing, DAST, headless, code or
  DoS templates, or without its rate limit;
- tool output, a hostname or a scope file that makes redbounty run a command,
  write outside its state folder, or execute SQL;
- a scope refusal that is not written to the log.

## What does not

These are known limits, documented in the README and the threat model. Open a
normal issue if you want to discuss them:

- the gate does not resolve DNS, and does not know who operates a host;
- a wrong scope file is enforced faithfully;
- false positives and false negatives of the nuclei templates;
- what the five external tools do inside the flags they are given, and
  vulnerabilities in those tools;
- anyone who can edit your state folder or your PATH can change what runs.
