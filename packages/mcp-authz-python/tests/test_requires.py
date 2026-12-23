"""A permission only some arguments need: `requires` on a tool or prompt's price."""

from collections.abc import Mapping

import pytest

from mcp_authz import Decision, Identity, decision_at, define_policy
from mcp_authz._proxy_prices import prices_of
from mcp_authz.canonical_json import Json
from mcp_authz.compile import CompiledPolicy, Contract, compile_policy
from mcp_authz.conditions import Condition, approval_applies, argument_witnesses
from mcp_authz.definitions import loads_exact
from mcp_authz.diff import diff_policy

REQUIREMENT: dict[str, Json] = {"permission": "cases:write", "when": [{"argument": "id", "in": ["VIP-1"]}]}
REQUIRES: list[Json] = [REQUIREMENT]
VIP_NEEDS_WRITE: Json = {"permission": "cases:read", "requires": REQUIRES}
CONTRACTS: Mapping[str, Contract] = {
    "cases": {
        "get_case": {"name": "get_case", "inputSchema": {"type": "object"}},
        "resource:all": {"name": "all", "uri": "cases://all"},
    }
}
DANA = Identity(issuer="https://login.acme.com", sub="d", email="dana@acme.com", email_verified=True)
ALICE = Identity(issuer="https://login.acme.com", sub="a", email="alice@acme.com", email_verified=True)


def _spec(servers: Json) -> Mapping[str, Json]:
    return {
        "roles": {"reader": ["cases:read"], "lead": ["cases:read", "cases:write"]},
        "rules": [
            {"id": "staff", "match": {"domain": "acme.com"}, "role": "reader"},
            {"id": "alice", "match": {"email": "alice@acme.com"}, "role": "lead"},
        ],
        "servers": servers,
    }


def _compiled(get_case: Json = VIP_NEEDS_WRITE) -> CompiledPolicy:
    result = compile_policy(define_policy(_spec({"cases": {"tools": {"get_case": get_case}}})), CONTRACTS)
    assert result.value is not None, result.diagnostics
    return result.value


def test_decides_per_call_and_names_what_the_caller_lacks() -> None:
    policy = _compiled()
    decided = policy.decide(DANA, "cases", "get_case")

    assert decided.as_json() == {"effect": "allow", "permission": "cases:read", "missing": REQUIRES}
    assert decision_at(decided, {"id": "C1"}) == Decision("allow", permission="cases:read")
    assert decision_at(decided, {"id": "VIP-1"}) == Decision("deny", reason="no-permission", permission="cases:write")
    # An argument the condition cannot read is held to the stricter rule.
    assert decision_at(decided, {}).effect == "deny"
    assert decision_at(decided, None).effect == "deny"
    assert policy.decide(ALICE, "cases", "get_case").as_json() == {"effect": "allow", "permission": "cases:read"}
    document = policy.policy.document
    assert isinstance(document, dict)
    assert document["servers"] == {"cases": {"tools": {"get_case": VIP_NEEDS_WRITE}, "prompts": {}, "resources": {}}}


def test_a_conditional_approval_is_resolved_with_the_same_arguments() -> None:
    asked: dict[str, Json] = {"when": [{"argument": "amount", "above": 100}]}
    decided = _compiled({"permission": "cases:read", "approval": asked, "requires": REQUIRES}).decide(
        DANA, "cases", "get_case"
    )

    assert decided.effect == "require-approval"
    assert decision_at(decided, {"id": "C1", "amount": 5}) == Decision("allow", permission="cases:read")
    assert decision_at(decided, {"id": "C1", "amount": 500}).as_json() == {
        "effect": "require-approval",
        "permission": "cases:read",
        "when": asked["when"],
    }
    assert decision_at(decided, {"id": "VIP-1", "amount": 5}).effect == "deny"
    denied = Decision("deny", reason="disabled")
    assert decision_at(denied, {"id": "C1"}) is denied


def test_counts_a_permission_named_by_requires_as_used() -> None:
    result = compile_policy(define_policy(_spec({"cases": {"tools": {"get_case": VIP_NEEDS_WRITE}}})), CONTRACTS)

    assert "unused-permission" not in {diagnostic.code for diagnostic in result.diagnostics}


def test_shows_dropping_a_requirement_as_new_access_for_the_arguments_it_covered() -> None:
    before, after = _compiled(), _compiled("cases:read")

    diff = diff_policy(before, after)

    assert diff.status == "expanded"
    assert [(change.before.effect, change.after.effect) for change in diff.added] == [("deny", "allow")]
    assert all(change.arguments == {"id": "VIP-1"} or change.arguments == {} for change in diff.added)
    assert diff_policy(after, before).status == "restricted"
    assert diff_policy(before, before).status == "unchanged"


@pytest.mark.parametrize(
    ("servers", "message"),
    [
        (
            {"cases": {"resources": {"all": VIP_NEEDS_WRITE}}},
            "resources 'all' has 'requires', but a read has no arguments",
        ),
        ({"cases": {"skills": {"all": VIP_NEEDS_WRITE}}}, "skills 'all' has 'requires', but a read has no arguments"),
        (
            {
                "cases": {
                    "tools": {
                        "get_case": {"permission": "cases:read", "requires": [{**REQUIREMENT, "permission": "*"}]}
                    }
                }
            },
            "must name a permission, not '*'",
        ),
        (
            {
                "cases": {
                    "tools": {
                        "get_case": {
                            "permission": "cases:read",
                            "requires": [{**REQUIREMENT, "permission": "cases:delete"}],
                        }
                    }
                }
            },
            "requires 'cases:delete', but no role grants it",
        ),
        (
            {"cases": {"tools": {"get_case": {"permission": "cases:read", "requires": []}}}},
            "requires: [{ permission, when",
        ),
        (
            {
                "cases": {
                    "tools": {"get_case": {"permission": "cases:read", "requires": [{"permission": "cases:write"}]}}
                }
            },
            "requires: [{ permission, when",
        ),
        (
            {
                "cases": {
                    "tools": {"get_case": {"permission": "cases:read", "requires": [{"permission": "", "when": []}]}}
                }
            },
            "requires: [{ permission, when",
        ),
    ],
)
def test_refuses_a_requirement_that_could_never_be_judged_or_held(servers: Json, message: str) -> None:
    with pytest.raises(ValueError, match=message.replace("[", r"\[").replace("*", r"\*")):
        define_policy(_spec(servers))


def test_a_number_written_more_precisely_than_a_float_holds_is_held_to_the_requirement() -> None:
    """Judged as 20.0 it would slip under the threshold, while the upstream reads the digits forwarded."""

    over_20 = (Condition("amount", "above", 20),)
    equals_20 = (Condition("amount", "equals", 20),)
    for text, asks in (("20.000000000000001", True), ("20", False), ("20.0", False), ("2e1", False), ("25", True)):
        assert approval_applies(over_20, loads_exact(f'{{"amount":{text}}}')) is asks, text
    assert approval_applies(equals_20, loads_exact('{"amount":20.000000000000001}')) is True
    # One number spelled two ways is judged one way, as the TypeScript package judges it.
    over_1e23 = (Condition("amount", "above", 1e23),)
    for spelling in ("1e23", "100000000000000000000000"):
        assert approval_applies(over_1e23, loads_exact(f'{{"amount":{spelling}}}')) is False, spelling
    past_2_53 = (Condition("id", "above", 9007199254740992),)
    assert approval_applies(past_2_53, loads_exact('{"id":9007199254740993}')) is True
    assert approval_applies(past_2_53, loads_exact('{"id":9007199254740992}')) is False


def test_the_proxy_prices_judge_arguments_as_written() -> None:
    prices = prices_of(
        _compiled(
            {
                "permission": "cases:read",
                "requires": [{"permission": "cases:write", "when": [{"argument": "amount", "above": 20}]}],
            }
        ),
        "cases",
    )
    exact = loads_exact('{"amount":20.000000000000001}')
    assert prices.lacked("tools/call", ["get_case"], exact, lambda _: False) == "cases:write"
    assert prices.lacked("tools/call", ["get_case"], {"amount": 20}, lambda _: False) is None


def test_witnesses_see_past_a_threshold_too_large_to_step_over() -> None:
    """``1e20 + 1`` is ``1e20``: a diff sampling there would miss every call past it."""

    amounts = [w.get("amount") for w in argument_witnesses((Condition("amount", "above", 1e20),))]
    numbers = [a for a in amounts if isinstance(a, float)]
    assert any(a > 1e20 for a in numbers) and any(a < 1e20 for a in numbers)
    assert [w.get("amount") for w in argument_witnesses((Condition("amount", "above", 20),))][:4] == [None, 19, 20, 21]

    huge = (Condition("amount", "above", 1e308), Condition("amount", "below", 1.6e308))
    assert 1.3e308 in [w.get("amount") for w in argument_witnesses(huge)]

    before = _compiled({"permission": "cases:read", "requires": [_amount("above")]})
    after = _compiled({"permission": "cases:read", "requires": [_amount("below")]})
    assert diff_policy(before, after).status != "unchanged"


def _amount(op: str) -> Json:
    return {"permission": "cases:write", "when": [{"argument": "amount", op: 1e20}]}
