"""Diff cases the shared fixtures cannot hold, since they all start from one policy."""

from collections.abc import Mapping

from mcp_authz import define_policy
from mcp_authz.canonical_json import Json
from mcp_authz.compile import CompiledPolicy, Contract, compile_policy
from mcp_authz.diff import diff_policy

ISSUER = "https://issuer.example"
CONTRACTS: Mapping[str, Contract] = {"demo": {"action": {"name": "action", "inputSchema": {"type": "object"}}}}


def _compiled(rules: list[Json], action: Json) -> CompiledPolicy:
    spec: Mapping[str, Json] = {
        "roles": {"user": ["act"]},
        "rules": rules,
        "servers": {"demo": {"tools": {"action": action}}},
    }
    result = compile_policy(define_policy(spec), CONTRACTS)
    assert result.value is not None, result.diagnostics
    return result.value


def _approval(*when: Json) -> Json:
    return {"permission": "act", "approval": {"when": list(when)}}


def test_finds_approval_dropped_strictly_between_close_thresholds() -> None:
    everyone: list[Json] = [{"match": {"issuer": ISSUER}, "role": "user"}]
    before = _compiled(everyone, _approval({"argument": "amount", "above": 0.4}))
    after = _compiled(everyone, _approval({"argument": "amount", "above": 0.6}, {"argument": "amount", "equals": 0.6}))

    result = diff_policy(before, after)

    assert result.status == "expanded"
    amounts = [change.arguments["amount"] for change in result.added if change.arguments is not None]
    assert amounts and all(isinstance(a, float) and 0.4 < a < 0.6 for a in amounts)


def test_does_not_mistake_a_named_subject_for_anyone_else() -> None:
    for sub in ("mcp-authz:unnamed", "mcp-authz-unnamed"):
        before = _compiled([{"match": {"issuer": ISSUER, "sub": sub}, "role": "user"}], "act")
        after = _compiled([{"match": {"issuer": ISSUER}, "role": "user"}], "act")

        result = diff_policy(before, after)

        assert result.status == "expanded"
        assert all(change.witness.sub != sub for change in result.added)


def test_gives_up_on_too_many_argument_combinations_before_building_them() -> None:
    everyone: list[Json] = [{"match": {"issuer": ISSUER}, "role": "user"}]
    # Five values for each of twelve arguments: 244,140,625 combinations, far past the limit.
    policy = _compiled(everyone, _approval(*({"argument": f"a{i}", "above": 20} for i in range(12))))

    assert diff_policy(policy, policy).status == "indeterminate"
