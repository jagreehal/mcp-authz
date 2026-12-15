import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TypedDict, cast

import pytest

from mcp_authz import (
    Identity,
    classify_scoped_request,
    decode_mcp_name_header,
    define_policy,
    scopes_for_capability,
)
from mcp_authz.canonical_json import Json
from mcp_authz.compile import CompiledPolicy, compile_policy
from mcp_authz.definitions import changed_fields
from mcp_authz.diff import diff_policy, introduces_access

CONFORMANCE = Path(__file__).parents[3] / "conformance" / "v2"


def fixture(path: str) -> dict[str, Any]:
    document = cast(dict[str, Any], json.loads((CONFORMANCE / path).read_text()))
    # A file that stopped being found, or stopped having cases, would otherwise
    # pass every loop below by never entering one.
    assert document.get("cases"), f"{path} has no cases"
    return document


def test_policy_decisions() -> None:
    document = fixture("policy/decisions.json")
    policy = define_policy(document["policy"])

    for case in document["cases"]:
        principal = policy(identity_from(case["identity"]))
        assert list(principal.roles) == case["expected"]["roles"], case["name"]
        assert list(principal.permissions) == case["expected"]["permissions"], case["name"]
        assert all(principal.can(permission) for permission in case["expected"]["can"]), case["name"]
        assert all(not principal.can(permission) for permission in case["expected"]["cannot"]), case["name"]


def test_policy_explanations() -> None:
    document = fixture("policy/explanations.json")
    policy = define_policy(document["policy"])

    for case in document["cases"]:
        identity = identity_from(case["identity"])
        explanation = policy.explain(identity)
        expected = case["expected"]

        assert [
            {"index": rule.index, "roles": list(rule.roles), "deny": rule.deny} for rule in explanation.matched
        ] == expected["matched"], case["name"]

        denied = explanation.denied_by.index if explanation.denied_by else None
        assert denied == expected["deniedBy"], case["name"]

        # An index that does not point at the rule it claims is worse than no index.
        for rule in explanation.matched:
            assert dict(rule.match) == document["policy"]["rules"][rule.index].get("match", {}), case["name"]

        # The explanation and the decision are the same answer, reached twice.
        assert list(explanation.principal.roles) == expected["roles"], case["name"]
        assert list(explanation.principal.permissions) == expected["permissions"], case["name"]
        assert policy(identity).permissions == explanation.principal.permissions, case["name"]


def test_policy_validation() -> None:
    for case in fixture("policy/validation.json")["cases"]:
        with pytest.raises(ValueError) as error:
            define_policy(case["policy"])
        assert case["errorIncludes"] in str(error.value), case["name"]


class _Who(TypedDict):
    issuer: str
    sub: str


class RawIdentity(_Who, total=False):
    email: str
    emailVerified: bool
    domain: str
    client: str
    claims: dict[str, Json]


def identity_from(raw: RawIdentity) -> Identity:
    return Identity(
        issuer=raw["issuer"],
        sub=raw["sub"],
        email=raw.get("email"),
        email_verified=raw.get("emailVerified", False),
        domain=raw.get("domain"),
        claims=raw.get("claims", {}),
        client=raw.get("client"),
    )


def test_policy_matching() -> None:
    document = fixture("policy/matching.json")
    policy = define_policy(document["policy"])

    for case in document["cases"]:
        explanation = policy.explain(identity_from(case["identity"]))
        assert [rule.id for rule in explanation.matched] == case["expected"]["matched"], case["name"]
        assert list(explanation.principal.roles) == case["expected"]["roles"], case["name"]


def test_compile() -> None:
    for case in fixture("compile/compile.json")["cases"]:
        result = compile_policy(define_policy(case["policy"]), case["contracts"])
        expected = case["expected"]

        assert result.ok == expected["ok"], case["name"]
        assert sorted({diagnostic.code for diagnostic in result.diagnostics}) == expected["diagnostics"], case["name"]
        if result.value is None:
            continue
        # The digests are the cross-language claim: the same bundle id names the same policy everywhere.
        assert result.value.provenance.as_json() == expected["provenance"], case["name"]
        if "document" in expected:
            # Spelled out where it helps a reader; the policy digest already pins it in every language.
            assert result.value.policy.document == expected["document"], case["name"]
        for decision in expected["decisions"]:
            actual = result.value.decide(identity_from(decision["identity"]), decision["server"], decision["label"])
            assert actual.as_json() == decision["decision"], (case["name"], decision["label"])


def test_diff() -> None:
    document = fixture("diff/diff.json")
    contracts = document["contracts"]

    def compiled(spec: Mapping[str, Json]) -> CompiledPolicy:
        result = compile_policy(define_policy(spec), contracts)
        assert result.value is not None, result.diagnostics
        return result.value

    before = compiled(document["before"])
    for case in document["cases"]:
        result = diff_policy(before, compiled(case["after"]))
        assert {
            "status": result.status,
            "classes": result.classes,
            "added": sorted(change.move for change in result.added),
            "removed": sorted(change.move for change in result.removed),
        } == case["expected"], case["name"]
        assert introduces_access(result) == (case["expected"]["status"] == "expanded")


def test_diff_fails_closed_past_its_limit() -> None:
    document = fixture("diff/diff.json")
    result = compile_policy(define_policy(document["before"]), document["contracts"])
    assert result.value is not None
    diff = diff_policy(result.value, result.value, limit=1)
    assert (diff.status, diff.exhaustive, introduces_access(diff)) == ("indeterminate", False, True)


def test_stable_subject_includes_issuer() -> None:
    policy = define_policy(
        {
            "roles": {"member": ["cases:read"]},
            "rules": [
                {
                    "match": {"issuer": "https://trusted.example", "sub": "shared-subject"},
                    "role": "member",
                }
            ],
        }
    )
    trusted = Identity(issuer="https://trusted.example", sub="shared-subject")
    other = Identity(issuer="https://other.example", sub="shared-subject")
    assert policy(trusted).can("cases:read")
    assert not policy(other).can("cases:read")


def test_scope_selection() -> None:
    document = fixture("protocol/scopes.json")
    for case in document["cases"]:
        name = case.get("capabilityName")
        if "headerName" in case:
            name = decode_mcp_name_header(case["headerName"])
        actual = scopes_for_capability(case["method"], name, document["map"], document["baseline"])
        assert actual == case["expected"], case["name"]


def test_routing() -> None:
    for case in fixture("protocol/routing.json")["cases"]:
        route = classify_scoped_request(case["headers"], case["body"])
        expected = case["expected"]
        assert route.kind == expected["kind"], case["name"]
        if route.kind == "modern":
            assert route.method == expected["method"], case["name"]
            assert route.name == expected.get("name"), case["name"]
        if route.kind == "reject":
            assert route.code == expected["code"], case["name"]


def test_non_post_routing_headers_stay_untrusted() -> None:
    route = classify_scoped_request(
        {"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "delete_case"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "delete_case"}},
        http_method="GET",
    )

    assert route.kind == "legacy"
    assert route.method is None
    assert route.name is None


def test_definition_drift() -> None:
    for case in fixture("definitions.json")["cases"]:
        assert changed_fields(case["recorded"], case["live"]) == case["expected"], case["name"]
