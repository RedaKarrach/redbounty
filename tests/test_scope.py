"""The scope gate is the tool's core safety property; these tests pin it down."""

from __future__ import annotations

import inspect
import logging
from pathlib import Path

import pytest

from redbounty.scope import (
    InvalidTarget,
    Rule,
    RuleKind,
    Scope,
    ScopedDomain,
    ScopedHost,
    ScopeGate,
    ScopeParseError,
    ScopeViolation,
    Verdict,
    load_gate,
    normalize_host,
    parse_rule,
    parse_scope_text,
)
from redbounty.store import Store

SCOPE_TEXT = """
# fictional program
*.example.com
example.org
203.0.113.0/24
198.51.100.7
2001:db8:1::/48

!admin.example.com
!*.corp.example.com
!203.0.113.99
"""


@pytest.fixture()
def scope() -> Scope:
    return parse_scope_text(SCOPE_TEXT)


@pytest.fixture()
def gate(scope: Scope) -> ScopeGate:
    return ScopeGate("acme", scope)


# -- normalisation ---------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("example.com", "example.com"),
        ("Example.COM", "example.com"),
        ("example.com.", "example.com"),
        ("  api.example.com  ", "api.example.com"),
        ("api.example.com:8443", "api.example.com"),
        ("https://API.example.com:8443/v1/users?id=1#frag", "api.example.com"),
        ("user:secret@api.example.com", "api.example.com"),
        ("_dmarc.example.com", "_dmarc.example.com"),
        ("münchen.example.com", "xn--mnchen-3ya.example.com"),
        ("203.0.113.5", "203.0.113.5"),
        ("http://203.0.113.5:8080/", "203.0.113.5"),
        ("2001:DB8:1::0001", "2001:db8:1::1"),
        ("[2001:db8:1::1]:8443", "2001:db8:1::1"),
        # The host is what follows the userinfo, not what precedes it.
        ("https://example.org@evil.test/", "evil.test"),
        ("example.org@evil.test", "evil.test"),
    ],
)
def test_normalize_host(target: str, expected: str) -> None:
    assert normalize_host(target) == expected


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "http://",
        "exa mple.com",
        "example.com\nevil.test",
        "example.com\tevil.test",
        "evil.test\\@example.com",  # browsers read '\' as '/'
        "a..example.com",
        ".example.com",
        "-bad.example.com",
        "bad-.example.com",
        "exa$mple.com",
        "*.example.com",  # a wildcard is a rule, not a host
        "example.com:99999",
        "example.com:http",
        "127.1",  # IPv4 shorthand resolvers accept
        "2130706433",
        "0x7f000001",
        "192.168.1.010",
        "a" * 64 + ".example.com",
        ".".join(["a" * 60] * 5),
    ],
)
def test_normalize_host_rejects_ambiguous_input(target: str) -> None:
    with pytest.raises(InvalidTarget):
        normalize_host(target)


# -- rule parsing ----------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "kind", "value"),
    [
        ("example.com", RuleKind.EXACT, "example.com"),
        ("https://App.Example.com/", RuleKind.EXACT, "app.example.com"),
        ("*.example.com", RuleKind.WILDCARD, "example.com"),
        ("https://*.Example.com", RuleKind.WILDCARD, "example.com"),
        ("203.0.113.7", RuleKind.IP, "203.0.113.7"),
        ("http://203.0.113.7", RuleKind.IP, "203.0.113.7"),
        ("203.0.113.0/24", RuleKind.CIDR, "203.0.113.0/24"),
        ("203.0.113.77/24", RuleKind.CIDR, "203.0.113.0/24"),
        ("2001:db8::/32", RuleKind.CIDR, "2001:db8::/32"),
    ],
)
def test_parse_rule(text: str, kind: RuleKind, value: str) -> None:
    assert parse_rule(text) == Rule(kind, value)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "*",
        "*.com",  # wildcard over a whole TLD
        "*.*.example.com",
        "api-*.example.com",
        "*example.com",
        "example.*",
        "*.203.0.113.7",
        "0.0.0.0/0",
        "::/0",
        "example.com/app",  # path-scoped: host-level rules cannot express it
        "https://example.com/app/*",
        "https://example.com/?debug=1",
        "exa mple.com",
    ],
)
def test_parse_rule_rejects_unsafe_or_unsupported(text: str) -> None:
    with pytest.raises(ScopeParseError):
        parse_rule(text)


def test_rule_round_trips_through_text() -> None:
    for text in ("example.com", "*.example.com", "203.0.113.7", "203.0.113.0/24"):
        assert str(parse_rule(text)) == text
        assert parse_rule(str(parse_rule(text))) == parse_rule(text)


# -- scope file parsing ----------------------------------------------------


def test_parse_scope_text_prefixes_and_comments(scope: Scope) -> None:
    assert [str(r) for r in scope.in_scope] == [
        "*.example.com",
        "example.org",
        "203.0.113.0/24",
        "198.51.100.7",
        "2001:db8:1::/48",
    ]
    assert [str(r) for r in scope.out_of_scope] == [
        "admin.example.com",
        "*.corp.example.com",
        "203.0.113.99",
    ]


def test_parse_scope_text_sections_and_dedup() -> None:
    scope = parse_scope_text(
        "[in-scope]\n*.example.com\nEXAMPLE.org  # trailing comment\nexample.org\n"
        "[Out of Scope]\nadmin.example.com\n"
        "[in]\n-legacy.example.com\n"
    )
    assert [str(r) for r in scope.in_scope] == ["*.example.com", "example.org"]
    assert [str(r) for r in scope.out_of_scope] == ["admin.example.com", "legacy.example.com"]


def test_parse_scope_text_reports_every_bad_line() -> None:
    with pytest.raises(ScopeParseError) as excinfo:
        parse_scope_text("*.example.com\n*.com\nexample.org/path\n")
    message = str(excinfo.value)
    assert "line 2" in message and "line 3" in message


@pytest.mark.parametrize("text", ["", "# only a comment\n", "!admin.example.com\n"])
def test_parse_scope_text_requires_an_in_scope_rule(text: str) -> None:
    with pytest.raises(ScopeParseError, match="no in-scope rules"):
        parse_scope_text(text)


def test_scope_json_round_trip(scope: Scope) -> None:
    assert Scope.from_json(scope.to_json()) == scope


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        "[]",
        '{"version": 99, "in_scope": ["example.com"], "out_of_scope": []}',
        '{"version": 1, "in_scope": "example.com", "out_of_scope": []}',
        '{"version": 1, "in_scope": [], "out_of_scope": []}',
        '{"version": 1, "in_scope": ["*.com"], "out_of_scope": []}',
        '{"version": 1, "in_scope": ["example.com"]}',
    ],
)
def test_scope_from_json_fails_closed(payload: str) -> None:
    with pytest.raises(ScopeParseError):
        Scope.from_json(payload)


# -- matching --------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "verdict"),
    [
        # wildcard: any depth of subdomain, but not the apex
        ("api.example.com", Verdict.IN_SCOPE),
        ("a.b.c.example.com", Verdict.IN_SCOPE),
        ("API.Example.COM.", Verdict.IN_SCOPE),
        ("https://shop.example.com:8443/cart?id=1", Verdict.IN_SCOPE),
        ("example.com", Verdict.UNMATCHED),
        # exact: that host only
        ("example.org", Verdict.IN_SCOPE),
        ("www.example.org", Verdict.UNMATCHED),
        # look-alikes must not ride on a suffix or prefix match
        ("evilexample.com", Verdict.UNMATCHED),
        ("example.com.evil.test", Verdict.UNMATCHED),
        ("api.example.com.evil.test", Verdict.UNMATCHED),
        ("example.org.evil.test", Verdict.UNMATCHED),
        ("notexample.org", Verdict.UNMATCHED),
        ("https://api.example.com@evil.test/", Verdict.UNMATCHED),
        ("https://evil.test/?next=api.example.com", Verdict.UNMATCHED),
        ("https://evil.test/api.example.com", Verdict.UNMATCHED),
        ("https://evil.test#api.example.com", Verdict.UNMATCHED),
        # exclusions beat inclusions
        ("admin.example.com", Verdict.OUT_OF_SCOPE),
        ("ADMIN.example.com:443", Verdict.OUT_OF_SCOPE),
        ("vpn.corp.example.com", Verdict.OUT_OF_SCOPE),
        ("a.b.corp.example.com", Verdict.OUT_OF_SCOPE),
        # exclusions are as literal as inclusions
        ("corp.example.com", Verdict.IN_SCOPE),
        ("x.admin.example.com", Verdict.IN_SCOPE),
        # addresses
        ("203.0.113.5", Verdict.IN_SCOPE),
        ("http://203.0.113.200:8080/", Verdict.IN_SCOPE),
        ("203.0.113.99", Verdict.OUT_OF_SCOPE),
        ("203.0.114.1", Verdict.UNMATCHED),
        ("198.51.100.7", Verdict.IN_SCOPE),
        ("198.51.100.8", Verdict.UNMATCHED),
        ("2001:db8:1::beef", Verdict.IN_SCOPE),
        ("[2001:db8:1::beef]:443", Verdict.IN_SCOPE),
        ("2001:db8:2::1", Verdict.UNMATCHED),
        ("::ffff:203.0.113.5", Verdict.UNMATCHED),
        # anything unparseable is refused, never guessed at
        ("", Verdict.INVALID_TARGET),
        ("api.example.com evil.test", Verdict.INVALID_TARGET),
        ("evil.test\\@api.example.com", Verdict.INVALID_TARGET),
        ("*.example.com", Verdict.INVALID_TARGET),
        ("203.0.113", Verdict.INVALID_TARGET),
    ],
)
def test_scope_check(scope: Scope, target: str, verdict: Verdict) -> None:
    decision = scope.check(target)
    assert decision.verdict is verdict
    assert decision.allowed is (verdict is Verdict.IN_SCOPE)


def test_exclusion_wins_regardless_of_order() -> None:
    for text in ("*.example.com\n!admin.example.com", "!admin.example.com\n*.example.com"):
        assert parse_scope_text(text).check("admin.example.com").verdict is Verdict.OUT_OF_SCOPE
    # even when the very same host is listed on both sides
    both = parse_scope_text("admin.example.com\n!admin.example.com")
    assert both.check("admin.example.com").verdict is Verdict.OUT_OF_SCOPE


def test_decision_reports_the_matching_rule(scope: Scope) -> None:
    allowed = scope.check("api.example.com")
    assert (allowed.host, str(allowed.rule)) == ("api.example.com", "*.example.com")
    denied = scope.check("vpn.corp.example.com")
    assert str(denied.rule) == "*.corp.example.com"
    assert "exclusion" in denied.reason


# -- the gate --------------------------------------------------------------


def test_enforce_returns_a_scoped_host(gate: ScopeGate) -> None:
    cleared = gate.enforce("https://API.example.com/login")
    assert isinstance(cleared, ScopedHost)
    assert (cleared.program, cleared.host, cleared.rule) == (
        "acme",
        "api.example.com",
        "*.example.com",
    )
    assert str(cleared) == "api.example.com"


@pytest.mark.parametrize(
    ("target", "verdict"),
    [
        ("admin.example.com", Verdict.OUT_OF_SCOPE),
        ("evil.test", Verdict.UNMATCHED),
        ("example.com", Verdict.UNMATCHED),
        ("not a host", Verdict.INVALID_TARGET),
    ],
)
def test_enforce_refuses_and_logs(
    gate: ScopeGate, caplog: pytest.LogCaptureFixture, target: str, verdict: Verdict
) -> None:
    logger = logging.getLogger("redbounty")
    logger.propagate = True  # let caplog see it even if the CLI configured logging
    with (
        caplog.at_level(logging.WARNING, logger="redbounty.scope"),
        pytest.raises(ScopeViolation) as excinfo,
    ):
        gate.enforce(target)
    assert excinfo.value.decision.verdict is verdict
    assert excinfo.value.program == "acme"
    refusals = [r for r in caplog.records if r.getMessage() == "scope.refused"]
    assert len(refusals) == 1
    fields = refusals[0].fields  # type: ignore[attr-defined]
    assert fields["program"] == "acme"
    assert fields["target"] == target
    assert fields["verdict"] == verdict.value


def test_gate_has_no_bypass() -> None:
    """Hard rule 1: nothing in the gate's signature can skip the check."""
    assert list(inspect.signature(ScopeGate.enforce).parameters) == ["self", "target"]
    assert list(inspect.signature(ScopeGate.partition).parameters) == ["self", "targets"]
    assert list(inspect.signature(ScopeGate.__init__).parameters) == ["self", "program", "scope"]
    assert list(inspect.signature(Scope.check).parameters) == ["self", "target"]


def test_scoped_host_cannot_be_constructed_outside_the_gate() -> None:
    with pytest.raises(TypeError):
        ScopedHost("acme", "evil.test", "*.test", object())
    with pytest.raises(TypeError):
        ScopedHost("acme", "evil.test", "*.test")  # type: ignore[call-arg]


def test_partition_gates_every_discovered_host(gate: ScopeGate) -> None:
    discovered = [
        "api.example.com",
        "API.example.com",  # duplicate after normalisation
        "admin.example.com",
        "cdn.example.com",
        "tracker.thirdparty.test",
        "vpn.corp.example.com",
        "https://shop.example.com/cart",
        "",
    ]
    cleared, refused = gate.partition(discovered)
    assert [c.host for c in cleared] == ["api.example.com", "cdn.example.com", "shop.example.com"]
    assert all(isinstance(c, ScopedHost) for c in cleared)
    assert [d.verdict for d in refused] == [
        Verdict.OUT_OF_SCOPE,
        Verdict.UNMATCHED,
        Verdict.OUT_OF_SCOPE,
        Verdict.INVALID_TARGET,
    ]


def test_load_gate_reads_scope_from_the_store(tmp_path: Path, scope: Scope) -> None:
    with Store(tmp_path / "rp.db") as store:
        store.add_program("Acme", scope.to_json())
        gate = load_gate(store, "acme")
    assert gate.program == "Acme"
    assert gate.enforce("api.example.com").host == "api.example.com"
    with pytest.raises(ScopeViolation):
        gate.enforce("admin.example.com")


def test_load_gate_fails_closed_on_corrupt_scope(tmp_path: Path) -> None:
    with Store(tmp_path / "rp.db") as store:
        store.add_program("broken", '{"version": 1, "in_scope": ["*"], "out_of_scope": []}')
        with pytest.raises(ScopeParseError):
            load_gate(store, "broken")


# -- seeds for the recon pipeline ------------------------------------------


def test_enumeration_roots_come_only_from_in_scope_wildcards(gate: ScopeGate) -> None:
    roots = gate.enumeration_roots()
    assert [(r.domain, r.rule, r.program) for r in roots] == [
        ("example.com", "*.example.com", "acme"),
    ]
    assert all(isinstance(r, ScopedDomain) for r in roots)
    with pytest.raises(TypeError):
        ScopedDomain("acme", "evil.test", "*.evil.test", object())


def test_a_wildcard_swallowed_by_an_exclusion_is_not_enumerated() -> None:
    scope = parse_scope_text(
        "*.example.com\n*.dev.corp.example.com\n*.example.org\n"
        "!*.corp.example.com\n!*.example.org\n"
    )
    assert [r.domain for r in ScopeGate("acme", scope).enumeration_roots()] == ["example.com"]


def test_listed_hosts_are_the_literal_in_scope_entries_minus_exclusions() -> None:
    scope = parse_scope_text(
        "*.example.com\nexample.com\nadmin.example.com\n198.51.100.7\n203.0.113.0/24\n"
        "!admin.example.com\n"
    )
    hosts = ScopeGate("acme", scope).listed_hosts()
    assert [h.host for h in hosts] == ["example.com", "198.51.100.7"]
    assert all(isinstance(h, ScopedHost) for h in hosts)


@pytest.mark.parametrize(
    "target",
    [
        "fe80::1%eth0",
        "[fe80::1%25eth0]",
        "http://[fe80::1%25eth0]/",
        "fe80::1%25eth0",
        "10.0.0.1%1",
    ],
)
def test_ipv6_zone_ids_are_never_a_target(target: str) -> None:
    with pytest.raises(InvalidTarget):
        normalize_host(target)
    scope = parse_scope_text("fe80::/10\n10.0.0.0/8\n")
    assert scope.check(target).verdict is Verdict.INVALID_TARGET


# -- a scope file must never be read as wider than it was written -----------


@pytest.mark.parametrize(
    "text",
    [
        "in-scope:\n*.example.com\nout-of-scope:\nadmin.example.com\n",
        "*.example.com\nexclude\nadmin.example.com\n",
        "*.example.com\nOut of scope\nadmin.example.com\n",
    ],
)
def test_an_unrecognised_heading_is_an_error_not_a_host_rule(text: str) -> None:
    with pytest.raises(ScopeParseError) as excinfo:
        parse_scope_text(text)
    assert "line" in str(excinfo.value)


@pytest.mark.parametrize("prefix", ["\u2013", "\u2014", "\u2212", "\u2022", "\u00b7", "~", "+"])
def test_a_typographic_exclusion_mark_is_an_error_not_a_new_hostname(prefix: str) -> None:
    # Pasted from a program page: an en dash, a bullet. Python's IDNA codec
    # would turn "\u2013admin.example.com" into some other valid-looking name.
    with pytest.raises(ScopeParseError) as excinfo:
        parse_scope_text(f"*.example.com\n{prefix}admin.example.com\n")
    assert "line 2" in str(excinfo.value) and "'!' or '-'" in str(excinfo.value)


@pytest.mark.parametrize(
    "target",
    [
        "app\u200b.example.com",
        "app\uff0eexample.com",
        "app\u00ad.example.com",
        "a\u2013b.example.com",
    ],
)
def test_invisible_and_look_alike_separators_are_refused(target: str) -> None:
    with pytest.raises(InvalidTarget):
        normalize_host(target)


def test_idn_hostnames_still_work() -> None:
    assert normalize_host("M\u00fcnchen.example") == "xn--mnchen-3ya.example"


@pytest.mark.parametrize(
    "entry", ["api.example.com:8443", "https://api.example.com:9443", "[2001:db8::1]:8443"]
)
def test_a_port_scoped_inclusion_is_refused_rather_than_widened(entry: str) -> None:
    with pytest.raises(ScopeParseError) as excinfo:
        parse_scope_text(f"{entry}\n")
    assert "port" in str(excinfo.value)


def test_a_port_on_an_exclusion_excludes_the_whole_host() -> None:
    scope = parse_scope_text("*.example.com\n!admin.example.com:8443\n")
    assert scope.check("admin.example.com").verdict is Verdict.OUT_OF_SCOPE


@pytest.mark.parametrize("entry", ["fe80::%eth0/64", "fe80::1%eth0", "app%2eexample.com"])
def test_rules_with_a_percent_sign_are_refused(entry: str) -> None:
    with pytest.raises(ScopeParseError):
        parse_rule(entry)


def test_exclusions_that_touch_nothing_in_scope_are_reported() -> None:
    scope = parse_scope_text(
        "*.example.com\napi.example.org\n203.0.113.0/24\n"
        "!admin.example.com\n!*.corp.example.com\n!203.0.113.99\n!198.51.100.0/24\n"
        "!admin.exmaple.com\n!*.example.net\n"
    )
    assert [str(rule) for rule in scope.idle_exclusions()] == [
        "198.51.100.0/24",
        "admin.exmaple.com",
        "*.example.net",
    ]
