# Decisions

Choices that shaped redbounty, and why. Newest last.

## The gate returns a type, not a boolean

`ScopeGate.enforce` returns a `ScopedHost`, and the functions that build
command lines accept only that type. A check that returns `True` can be
forgotten on one code path; a value that cannot be constructed any other way
cannot. The same idea covers subfinder: it takes a `ScopedDomain`, which only
the gate's `enumeration_roots` produces.

## No bypass flag, not even for testing

Every tool like this eventually grows a `--force`. The demo and the tests
need no bypass because they use example domains and a runner that replays
recorded output, so there was never a reason to add one, and a test now fails
if one appears.

## Ambiguous input is refused, not interpreted

`2130706433` could be normalised to `127.0.0.1`. The gate refuses it instead.
If redbounty guesses one way and the tool it starts guesses another, the
check was made on a different host than the one that gets the traffic. The
cost is that the user sometimes has to retype a target in its plain form.

## A scope file that is not fully understood is rejected

A first version accepted any single word as a hostname. A file pasted with
`out-of-scope:` as a heading then turned the heading into a host rule and
every exclusion under it into an inclusion. Now a line must be a full
hostname, a wildcard, an address, a CIDR block or a bracketed heading, and
`program add` prints the rules it stored.

## Rules are host-level

Programs do scope by path and port. Supporting that would mean the gate has
to see every URL each tool requests, and it cannot: katana and nuclei decide
their own requests. A rule the tool cannot enforce is worse than none, so
such entries are refused as inclusions and documented as the user's job.

## External tools are subprocesses, never libraries

subfinder, httpx, katana, gau and nuclei are maintained by people who do that
full time. redbounty starts them with an argument list, no shell, and reads
what they print. It does not vendor, wrap or reimplement any of them, and it
reports cleanly when one is missing.

## Output is filtered by the stage's input set

Each stage keeps only results whose host was one of its cleared inputs.
Running the gate on output would also work, but it would let a result about
an in-scope host that was deliberately left out of this run (a `--target`
run) slip into the store.

## "Gone" is decided conservatively

Marking an asset gone when one tool does not list it produced noise: passive
subdomain sources are inconsistent from one day to the next. A host is gone
when the probe finished and it did not answer. A subdomain is gone when it
was neither listed nor answering. Endpoints and URLs are never marked gone.

## `reported` only after `confirmed`

The lifecycle allows almost any move, because triage is messy. The one fixed
rule is that a finding cannot be marked reported unless it was confirmed
first, by any route. The tool is for someone who lands findings by hand, and
its tracker should not make it easy to skip that step.

## Scanner hits are identified by a key, not by their title

The title is for people and can be edited. Whether a hit is already on file
is decided by template, matcher and base URL, stored in `dedup_key`. A hit
marked invalid stays dismissed after it is renamed.

## One SQLite file, no server

The data is small, single-user and wants to be backed up by copying a file.
WAL mode keeps a reader (a `diff` in another terminal) from blocking a run.

## Timestamps are strictly increasing

Change detection compares an asset's first sighting with a run's start time.
Windows clocks tick coarsely enough for two events to share a timestamp, and
any clock can step back. The store issues timestamps that always move
forward, including across restarts.
