"""Program scope: parsing, host matching and the scope gate.

The gate is the one place that decides whether a host may be touched. Its
rules, in order:

1. The target must reduce to a single, unambiguous host. Anything that does
   not (whitespace, backslashes, numeric IP shorthand, bad ports) is refused.
2. A matching out-of-scope rule always wins.
3. Otherwise a matching in-scope rule is required.
4. No match means refusal. There is no default-allow and no override.

Matching is host-level. ``*.example.com`` covers every subdomain at any depth
but not ``example.com`` itself; list the apex separately if it is in scope.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import SplitResult, urlsplit

from redbounty.logs import get_logger, log_event

if TYPE_CHECKING:
    from redbounty.store import Store

_log = get_logger("scope")

_LABEL_RE: Final = re.compile(r"\A(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")
_FORBIDDEN_RE: Final = re.compile(r"[\s\\\x00-\x1f\x7f]")
# A final label like "1" or "0x7f" makes resolvers read the whole name as an
# IPv4 address ("127.1", "2130706433"). No real TLD is numeric, so refuse.
_NUMERIC_LABEL_RE: Final = re.compile(r"\A(?:\d+|0x[0-9a-f]*)\Z")
_SECTION_RE: Final = re.compile(r"\A\[\s*(in|out)(?:[\s_-]*of)?(?:[\s_-]*scope)?\s*\]\Z", re.I)
_MAX_HOST_LENGTH: Final = 253
_JSON_VERSION: Final = 1


class ScopeError(Exception):
    """Base class for scope errors."""


class ScopeParseError(ScopeError):
    """A scope definition is malformed or broader than the tool will accept."""


class InvalidTarget(ScopeError):
    """A target cannot be reduced to one unambiguous host."""


class Verdict(StrEnum):
    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"
    UNMATCHED = "unmatched"
    INVALID_TARGET = "invalid_target"


class RuleKind(StrEnum):
    EXACT = "exact"
    WILDCARD = "wildcard"
    IP = "ip"
    CIDR = "cidr"


# -- host normalisation ----------------------------------------------------


def _try_ip(text: str) -> str | None:
    """Canonical form of ``text`` if it is a literal IP address, else ``None``."""
    if "%" in text:
        # An IPv6 zone id (fe80::1%eth0) names an interface on this machine.
        # It is never a program target, and it must not ride through a CIDR rule.
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _split(raw: str) -> SplitResult:
    text = raw.strip()
    if not text:
        raise InvalidTarget("empty target")
    if _FORBIDDEN_RE.search(text):
        raise InvalidTarget(f"whitespace, control or backslash character in {raw!r}")
    try:
        parts = urlsplit(text if "://" in text else f"//{text}")
        _ = parts.port  # validates the port; raises ValueError when malformed
    except ValueError as exc:
        raise InvalidTarget(f"cannot parse {raw!r}: {exc}") from exc
    if not parts.hostname:
        raise InvalidTarget(f"no host in {raw!r}")
    return parts


def _canonical_host(hostname: str) -> str:
    ip = _try_ip(hostname)
    if ip is not None:
        return ip
    host = hostname.lower().removesuffix(".")
    for char in host:
        # Letters, digits and combining marks (for IDN), plus the three ASCII
        # separators. The IDNA codec would otherwise fold a pasted en dash,
        # bullet or zero-width character into some other, valid-looking name.
        if not (char in ".-_" or char.isalnum() or unicodedata.category(char).startswith("M")):
            raise InvalidTarget(
                f"character {char!r} (U+{ord(char):04X}) is not allowed in hostname {hostname!r}"
            )
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTarget(f"invalid hostname {hostname!r}: {exc}") from exc
    if not ascii_host or len(ascii_host) > _MAX_HOST_LENGTH:
        raise InvalidTarget(f"invalid hostname length in {hostname!r}")
    labels = ascii_host.split(".")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise InvalidTarget(f"invalid label {label!r} in hostname {hostname!r}")
    if _NUMERIC_LABEL_RE.match(labels[-1]):
        raise InvalidTarget(f"ambiguous numeric host {hostname!r}; use a canonical IP")
    return ascii_host


def normalize_host(target: str) -> str:
    """Reduce a host, ``host:port`` or URL to its canonical host.

    Hostnames come back lower-case, punycoded, without a trailing dot; IP
    addresses come back in canonical form. Raises :class:`InvalidTarget` when
    the input is not exactly one unambiguous host.
    """
    ip = _try_ip(target.strip())
    if ip is not None:
        return ip
    return _canonical_host(_split(target).hostname or "")


# -- rules -----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Rule:
    """One scope entry. ``value`` is canonical (for a wildcard, the base domain)."""

    kind: RuleKind
    value: str

    def matches(self, host: str) -> bool:
        """Whether canonical ``host`` (from :func:`normalize_host`) is covered."""
        if self.kind is RuleKind.WILDCARD:
            return host.endswith(f".{self.value}")
        if self.kind is RuleKind.CIDR:
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                return False
            network = ipaddress.ip_network(self.value)
            return address.version == network.version and address in network
        return host == self.value

    def __str__(self) -> str:
        return f"*.{self.value}" if self.kind is RuleKind.WILDCARD else self.value


def parse_rule(text: str, *, exclusion: bool = False) -> Rule:
    """Parse one scope entry: a host, ``*.domain`` wildcard, IP or CIDR block.

    Rules are host-level. An in-scope entry that names a port is refused,
    because storing just its host would quietly put the host's other ports
    in scope. For an out-of-scope entry (``exclusion``) dropping the port
    only excludes more, so it is accepted.
    """
    entry = text.strip()
    if not entry:
        raise ScopeParseError("empty rule")
    if "%" in entry:
        raise ScopeParseError(f"{entry!r} contains '%'; zone ids and escapes are not allowed")

    ip = _try_ip(entry)
    if ip is not None:
        return Rule(RuleKind.IP, ip)
    if "/" in entry and "://" not in entry:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            pass
        else:
            if network.prefixlen == 0:
                raise ScopeParseError(f"{entry!r} covers the whole address space")
            return Rule(RuleKind.CIDR, str(network))

    try:
        parts = _split(entry)
        hostname = parts.hostname or ""
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ScopeParseError(
                f"{entry!r} is path-scoped; rules are host-level only. List the host "
                "itself if all of it is in scope, or exclude the whole host."
            )
        if parts.port is not None and not exclusion:
            raise ScopeParseError(
                f"{entry!r} names a port; rules are host-level only, so the host's other "
                "ports would be probed too. List the bare host if all of it is in scope."
            )
        if hostname.startswith("*."):
            base = _canonical_host(hostname[2:])
            if _try_ip(base) is not None or "." not in base:
                raise ScopeParseError(f"wildcard {entry!r} is too broad")
            return Rule(RuleKind.WILDCARD, base)
        if "*" in hostname:
            raise ScopeParseError(
                f"unsupported wildcard in {entry!r}; only a leading '*.' is allowed"
            )
        host = _canonical_host(hostname)
    except InvalidTarget as exc:
        raise ScopeParseError(str(exc)) from exc
    if _try_ip(host) is not None:
        return Rule(RuleKind.IP, host)
    if "." not in host:
        # "exclude", "out-of-scope:" and similar would otherwise become a
        # one-label host rule and turn the lines under them into inclusions.
        raise ScopeParseError(
            f"{entry!r} is not a full hostname. If this line is a heading, write "
            "[in-scope] or [out-of-scope]."
        )
    return Rule(RuleKind.EXACT, host)


def _overlaps(included: Rule, excluded: Rule) -> bool:
    """Whether ``excluded`` can take anything away from ``included``."""
    if excluded.kind in (RuleKind.EXACT, RuleKind.IP):
        return included.matches(excluded.value)
    if excluded.kind is RuleKind.WILDCARD:
        if included.kind is RuleKind.WILDCARD:
            return (
                included.value == excluded.value
                or included.matches(f"x.{excluded.value}")
                or excluded.matches(f"x.{included.value}")
            )
        return excluded.matches(included.value)
    network = ipaddress.ip_network(excluded.value)
    if included.kind is RuleKind.CIDR:
        other = ipaddress.ip_network(included.value)
        return network.version == other.version and network.overlaps(other)
    return included.kind is RuleKind.IP and excluded.matches(included.value)


# -- scope -----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    target: str
    host: str | None
    verdict: Verdict
    rule: Rule | None = None
    detail: str = ""

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.IN_SCOPE

    @property
    def reason(self) -> str:
        if self.verdict is Verdict.IN_SCOPE:
            return f"in scope via {self.rule}"
        if self.verdict is Verdict.OUT_OF_SCOPE:
            return f"out of scope: matches exclusion {self.rule}"
        if self.verdict is Verdict.UNMATCHED:
            return "no in-scope rule matches"
        return f"invalid target: {self.detail}"


@dataclass(frozen=True, slots=True)
class Scope:
    in_scope: tuple[Rule, ...]
    out_of_scope: tuple[Rule, ...] = ()

    def check(self, target: str) -> ScopeDecision:
        """Classify ``target``. Never raises; an unusable target is a refusal."""
        try:
            host = normalize_host(target)
        except InvalidTarget as exc:
            return ScopeDecision(target, None, Verdict.INVALID_TARGET, detail=str(exc))
        for rule in self.out_of_scope:
            if rule.matches(host):
                return ScopeDecision(target, host, Verdict.OUT_OF_SCOPE, rule)
        for rule in self.in_scope:
            if rule.matches(host):
                return ScopeDecision(target, host, Verdict.IN_SCOPE, rule)
        return ScopeDecision(target, host, Verdict.UNMATCHED)

    def idle_exclusions(self) -> tuple[Rule, ...]:
        """Out-of-scope rules that touch nothing in scope: usually a typo."""
        return tuple(
            rule
            for rule in self.out_of_scope
            if not any(_overlaps(included, rule) for included in self.in_scope)
        )

    def to_json(self) -> str:
        return json.dumps(
            {
                "version": _JSON_VERSION,
                "in_scope": [str(rule) for rule in self.in_scope],
                "out_of_scope": [str(rule) for rule in self.out_of_scope],
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> Scope:
        try:
            data: Any = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ScopeParseError(f"scope_json is not valid JSON: {exc}") from exc
        if not isinstance(data, dict) or data.get("version") != _JSON_VERSION:
            raise ScopeParseError("scope_json has an unknown shape or version")
        lists: list[tuple[Rule, ...]] = []
        for key in ("in_scope", "out_of_scope"):
            entries = data.get(key)
            if not isinstance(entries, list) or not all(isinstance(e, str) for e in entries):
                raise ScopeParseError(f"scope_json field {key!r} must be a list of strings")
            lists.append(tuple(parse_rule(entry) for entry in entries))
        if not lists[0]:
            raise ScopeParseError("scope has no in-scope rules")
        return cls(in_scope=lists[0], out_of_scope=lists[1])


def parse_scope_text(text: str) -> Scope:
    """Parse a scope file.

    One entry per line; ``#`` starts a comment. A leading ``!`` or ``-`` marks
    an out-of-scope entry, as does any entry under an ``[out-of-scope]``
    header (``[in-scope]`` switches back). Every bad line is reported.
    """
    included: dict[Rule, None] = {}
    excluded: dict[Rule, None] = {}
    errors: list[str] = []
    section_excludes = False
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        header = _SECTION_RE.match(line)
        if header:
            section_excludes = header.group(1).lower() == "out"
            continue
        excludes = section_excludes
        if line[0] in "!-":
            excludes, line = True, line[1:]
        try:
            rule = parse_rule(line, exclusion=excludes)
        except ScopeParseError as exc:
            hint = ""
            if not (line[0].isalnum() or line[0] in "*[_"):
                hint = " (to mark an entry out of scope, start the line with '!' or '-')"
            errors.append(f"line {number}: {exc}{hint}")
            continue
        (excluded if excludes else included)[rule] = None
    if not included and not errors:
        errors.append("scope has no in-scope rules")
    if errors:
        raise ScopeParseError("\n".join(errors))
    return Scope(in_scope=tuple(included), out_of_scope=tuple(excluded))


# -- the gate --------------------------------------------------------------

_GATE_TOKEN: Final = object()


@dataclass(frozen=True, slots=True)
class ScopedHost:
    """A host the gate has cleared for one program.

    Tool runners accept only this type, never a bare string, so a host cannot
    reach a subprocess without passing :meth:`ScopeGate.enforce`. Instances
    can only be minted inside this module.
    """

    program: str
    host: str
    rule: str
    _token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _GATE_TOKEN:
            raise TypeError("ScopedHost can only be created by ScopeGate")

    def __str__(self) -> str:
        return self.host


@dataclass(frozen=True, slots=True)
class ScopedDomain:
    """Base domain of an in-scope wildcard, cleared for passive enumeration only.

    It is a different type from :class:`ScopedHost` on purpose: the base of
    ``*.example.com`` is not itself in scope unless listed, so it must never
    be handed to a tool that sends traffic to it.
    """

    program: str
    domain: str
    rule: str
    _token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _GATE_TOKEN:
            raise TypeError("ScopedDomain can only be created by ScopeGate")

    def __str__(self) -> str:
        return self.domain


class ScopeViolation(ScopeError):
    """Raised by the gate when a target must not be touched."""

    def __init__(self, program: str, decision: ScopeDecision) -> None:
        super().__init__(f"{decision.target!r} refused for {program!r}: {decision.reason}")
        self.program = program
        self.decision = decision


class ScopeGate:
    """Scope enforcement for one program. Deliberately has no bypass."""

    def __init__(self, program: str, scope: Scope) -> None:
        self.program = program
        self.scope = scope

    def enforce(self, target: str) -> ScopedHost:
        """Return the cleared host, or log the refusal and raise ScopeViolation."""
        decision = self.scope.check(target)
        if not decision.allowed or decision.host is None or decision.rule is None:
            self._log_refusal(decision)
            raise ScopeViolation(self.program, decision)
        log_event(
            _log,
            logging.DEBUG,
            "scope.allowed",
            program=self.program,
            host=decision.host,
            rule=str(decision.rule),
        )
        return ScopedHost(self.program, decision.host, str(decision.rule), _GATE_TOKEN)

    def partition(self, targets: Iterable[str]) -> tuple[list[ScopedHost], list[ScopeDecision]]:
        """Gate a batch (e.g. discovered subdomains): cleared hosts and refusals.

        Cleared hosts are de-duplicated in first-seen order. Every refusal is
        logged; nothing refused is ever returned as usable.
        """
        cleared: dict[str, ScopedHost] = {}
        refused: list[ScopeDecision] = []
        for target in targets:
            try:
                scoped = self.enforce(target)
            except ScopeViolation as exc:
                refused.append(exc.decision)
            else:
                cleared.setdefault(scoped.host, scoped)
        return list(cleared.values()), refused

    def listed_hosts(self) -> list[ScopedHost]:
        """Hosts and addresses named outright in scope, minus excluded ones."""
        literal = (RuleKind.EXACT, RuleKind.IP)
        cleared: dict[str, ScopedHost] = {}
        for rule in self.scope.in_scope:
            if rule.kind in literal and self.scope.check(rule.value).allowed:
                cleared.setdefault(rule.value, self.enforce(rule.value))
        return list(cleared.values())

    def enumeration_roots(self) -> list[ScopedDomain]:
        """Base domains of in-scope wildcards, for passive subdomain enumeration.

        A wildcard that an out-of-scope wildcard swallows whole is left out.
        Whatever enumeration returns still has to pass :meth:`partition`.
        """
        roots: dict[str, ScopedDomain] = {}
        for rule in self.scope.in_scope:
            if rule.kind is not RuleKind.WILDCARD:
                continue
            swallowed = any(
                other.kind is RuleKind.WILDCARD
                and (rule.value == other.value or rule.value.endswith(f".{other.value}"))
                for other in self.scope.out_of_scope
            )
            if swallowed:
                log_event(
                    _log,
                    logging.WARNING,
                    "scope.root_excluded",
                    program=self.program,
                    rule=str(rule),
                )
                continue
            roots.setdefault(
                rule.value, ScopedDomain(self.program, rule.value, str(rule), _GATE_TOKEN)
            )
        return list(roots.values())

    def _log_refusal(self, decision: ScopeDecision) -> None:
        log_event(
            _log,
            logging.WARNING,
            "scope.refused",
            program=self.program,
            target=decision.target,
            host=decision.host,
            verdict=decision.verdict.value,
            rule=str(decision.rule) if decision.rule is not None else None,
            reason=decision.reason,
        )


def load_gate(store: Store, program: int | str) -> ScopeGate:
    """Build the gate for a stored program from its ``scope_json``."""
    record = store.get_program(program)
    return ScopeGate(record.name, Scope.from_json(record.scope_json))
