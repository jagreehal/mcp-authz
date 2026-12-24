"""A policy compiled against the contracts of the servers it prices.

The same compile as the TypeScript package's, to the byte: the same diagnostics,
the same decision for each identity and capability, and the same digests, so a
bundle id read in a Python service names the policy a TypeScript CI checked.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

from .canonical_json import Json, digest_of
from .conditions import Condition, approval_applies
from .identity import Identity
from .policy import EVALUATOR, OFF, Entry, Explanation, Policy, Price, Requirement

INSTRUCTIONS = "server:instructions"
PACKAGE = "server:package"
PREFIXES: tuple[tuple[str, Literal["prompt", "resource", "skill"]], ...] = (
    ("prompt:", "prompt"),
    ("resource:", "resource"),
    ("skill:", "skill"),
)
#: The resource template the skills extension registers for every skill's files.
SKILLS_TEMPLATE = "io.modelcontextprotocol/skills"
# A `..` segment, written out or percent-encoded, would climb out of a skill's folder.
PARENT = re.compile(r"(?:^|/)(?:\.|%2e){2}(?:/|$)", re.IGNORECASE)
PORTAL_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
TEMPLATE_VARIABLE = re.compile(r"\{[^{}]+\}")

Contract = Mapping[str, Mapping[str, Json]]
Severity = Literal["error", "warning", "note"]


@dataclass(frozen=True, slots=True)
class Diagnostic:
    severity: Severity
    code: str
    message: str
    server: str | None = None
    capability: str | None = None


@dataclass(frozen=True, slots=True)
class Capability:
    server: str
    kind: Literal["tool", "prompt", "resource", "resource-template", "skill"]
    name: str
    label: str
    price: Entry | Literal["unassigned"]
    uri: str | None = None
    """A resource's URI, a template's URI template, or a skill's `SKILL.md` URI, from the contract."""


@dataclass(frozen=True, slots=True)
class Decision:
    effect: Literal["allow", "require-approval", "deny"]
    reason: str | None = None
    permission: str | None = None
    rule: str | None = None
    boundary: str | None = None
    when: tuple[Condition, ...] | None = None
    """For require-approval: only calls whose arguments meet one of these."""
    missing: tuple[Requirement, ...] = ()
    """What this caller lacks for some calls: one whose arguments meet a requirement's conditions is denied."""

    def as_json(self) -> dict[str, Json]:
        """The wire shape, keys left out when they carry nothing, as TypeScript writes it."""

        fields = {
            "effect": self.effect,
            "reason": self.reason,
            "permission": self.permission,
            "rule": self.rule,
            "boundary": self.boundary,
        }
        shaped: dict[str, Json] = {key: value for key, value in fields.items() if value is not None}
        if self.when is not None:
            shaped["when"] = [condition.as_json() for condition in self.when]
        if self.missing:
            shaped["missing"] = [requirement.as_json() for requirement in self.missing]
        return shaped


@dataclass(frozen=True, slots=True)
class Provenance:
    policy_digest: str
    contract_digests: Mapping[str, str]
    bundle_digest: str
    evaluator: str = EVALUATOR
    schema_version: int = 1

    def as_json(self) -> dict[str, Json]:
        return {
            "schemaVersion": self.schema_version,
            "evaluator": self.evaluator,
            "policyDigest": self.policy_digest,
            "contractDigests": dict(self.contract_digests),
            "bundleDigest": self.bundle_digest,
        }


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    policy: Policy
    provenance: Provenance
    servers: Mapping[str, Mapping[str, Capability]]
    contracts: Mapping[str, Contract]
    """What each server recorded when its capabilities were approved, which a proxy holds it to."""

    def decide(self, identity: Identity, server: str, label: str) -> Decision:
        """What this identity may do with this capability, and why not when it may not."""

        capability = self.servers.get(server, {}).get(label)
        if capability is None:
            return Decision("deny", reason="unknown-capability")
        return _decision_for(capability.price, self.policy, identity)


@dataclass(frozen=True, slots=True)
class CompileResult:
    diagnostics: tuple[Diagnostic, ...]
    value: CompiledPolicy | None = field(default=None)

    @property
    def ok(self) -> bool:
        return self.value is not None


def compile_policy(policy: Policy, contracts: Mapping[str, Contract]) -> CompileResult:
    """Check the policy against what each server recorded, and freeze the result with its provenance."""

    diagnostics: list[Diagnostic] = [
        Diagnostic(
            "warning",
            "server-not-in-policy",
            f"A contract was given for '{name}', which the policy does not mention: nothing on it is reachable.",
            server=name,
        )
        for name in contracts
        if name not in policy.servers
    ]
    servers: dict[str, dict[str, Capability]] = {}
    for name, prices in policy.servers.items():
        contract = contracts.get(name)
        if contract is None:
            diagnostics.append(
                Diagnostic(
                    "error",
                    "no-contract",
                    f"The policy prices '{name}', but no contract was given for it. "
                    "Record one with mcp-contract record.",
                    server=name,
                )
            )
            continue
        servers[name] = _compile_server(name, prices, contract, diagnostics)

    diagnostics.extend(_unused_permissions(policy))
    diagnostics.extend(_wildcards(policy, servers))
    diagnostics.extend(_rule_warnings(policy))

    if any(diagnostic.severity == "error" for diagnostic in diagnostics):
        return CompileResult(tuple(diagnostics))
    served = {name: contracts[name] for name in servers}
    return CompileResult(tuple(diagnostics), CompiledPolicy(policy, _provenance(policy, served), servers, served))


def _compile_server(
    server: str, prices: Mapping[str, Mapping[str, Entry]], contract: Contract, diagnostics: list[Diagnostic]
) -> dict[str, Capability]:
    capabilities = {
        label: _capability(server, prices, label, definition)
        for label, definition in contract.items()
        if label not in (INSTRUCTIONS, PACKAGE)
    }
    diagnostics.extend(_portal_problem(capability) for capability in capabilities.values() if _bad_portal(capability))
    diagnostics.extend(_not_recorded(server, prices, capabilities))
    diagnostics.extend(_unassigned(server, capabilities))
    templates = [c for c in capabilities.values() if c.kind == "resource-template" and c.uri is not None]
    diagnostics.extend(_overlapping_templates(server, templates))
    diagnostics.extend(_templates_without_variables(server, templates))
    return capabilities


def _not_recorded(
    server: str, prices: Mapping[str, Mapping[str, Entry]], capabilities: Mapping[str, Capability]
) -> list[Diagnostic]:
    """A price for something the contract never recorded: a change to it would go unseen."""

    labels = [name if kind == "tool" else f"{kind}:{name}" for kind, named in prices.items() for name in named]
    return [
        Diagnostic(
            "error",
            "not-recorded",
            f"'{label}' is priced, but the contract for '{server}' has no record of it, "
            "so a change to it would go unnoticed. Record the server again.",
            server=server,
            capability=label,
        )
        for label in labels
        if label not in capabilities
    ]


def _unassigned(server: str, capabilities: Mapping[str, Capability]) -> list[Diagnostic]:
    # A skills server also lists its skills' files, and a template for them, as
    # resources. The skill's price covers those, so they need none of their own.
    skills = [c.uri for c in capabilities.values() if c.kind == "skill" and c.uri is not None]
    unassigned = [
        capability.label
        for capability in capabilities.values()
        if capability.price == "unassigned" and not _of_skill(capability, skills)
    ]
    if not unassigned:
        return []
    return [
        Diagnostic(
            "warning",
            "unassigned",
            f"Nobody can reach these on '{server}' until the policy prices them (or says false): "
            f"{', '.join(unassigned)}.",
            server=server,
        )
    ]


def _of_skill(capability: Capability, skills: list[str]) -> bool:
    if capability.kind not in ("resource", "resource-template"):
        return False
    uri = capability.uri
    return capability.name == SKILLS_TEMPLATE or (uri is not None and any(skill_covers(s, uri) for s in skills))


def skill_covers(skill_uri: str, target: str) -> bool:
    """Whether a skill recorded at its `SKILL.md` URI covers a URI: its folder, and every file beside or below it."""

    # A skill URI with no folder covers only itself.
    if "/" not in skill_uri:
        return target == skill_uri
    folder = skill_uri[: skill_uri.rfind("/") + 1]
    return target == folder[:-1] or (target.startswith(folder) and not PARENT.search(target))


def _capability(
    server: str, prices: Mapping[str, Mapping[str, Entry]], label: str, definition: Mapping[str, Json]
) -> Capability:
    kind, name = _kind_of(label)
    template = definition.get("uriTemplate")
    uri = template if isinstance(template, str) else definition.get("uri")
    return Capability(
        server=server,
        kind="resource-template" if kind == "resource" and isinstance(template, str) else kind,
        name=name,
        label=label,
        price=prices.get(kind, {}).get(name, "unassigned"),
        uri=uri if isinstance(uri, str) else None,
    )


def _kind_of(label: str) -> tuple[Literal["tool", "prompt", "resource", "skill"], str]:
    for prefix, kind in PREFIXES:
        if label.startswith(prefix):
            return kind, label[len(prefix) :]
    return "tool", label


def _bad_portal(capability: Capability) -> bool:
    return capability.kind == "tool" and not PORTAL_NAME.match(f"{capability.server}__{capability.name}")


def _portal_problem(capability: Capability) -> Diagnostic:
    wire = f"{capability.server}__{capability.name}"
    return Diagnostic(
        "warning",
        "portal-name",
        f"'{wire}' is not a tool name every client accepts ([A-Za-z0-9_-], at most 64 characters), "
        "so a portal could not list it.",
        server=capability.server,
        capability=capability.label,
    )


def _overlapping_templates(server: str, templates: list[Capability]) -> list[Diagnostic]:
    """Two templates whose literal starts agree may both cover one URI, and then both permissions are needed."""

    return [
        Diagnostic(
            "warning",
            "templates-overlap",
            f"'{a.uri}' and '{b.uri}' may cover the same URI. "
            "A read of one needs every matching permission, and one false among them denies it.",
            server=server,
            capability=a.label,
        )
        for index, a in enumerate(templates)
        for b in templates[index + 1 :]
        if _may_overlap(a.uri or "", b.uri or "")
    ]


def _templates_without_variables(server: str, templates: list[Capability]) -> list[Diagnostic]:
    return [
        Diagnostic(
            "error",
            "bad-template",
            f"'{t.uri}' has no variables, so it names one URI: record it as a uri, not a uriTemplate.",
            server=server,
            capability=t.label,
        )
        for t in templates
        if not TEMPLATE_VARIABLE.search(t.uri or "")
    ]


def _may_overlap(a: str, b: str) -> bool:
    start_a, start_b = a.split("{", 1)[0], b.split("{", 1)[0]
    return start_a.startswith(start_b) or start_b.startswith(start_a)


def _required_permissions(policy: Policy) -> set[str]:
    entries = [entry for kinds in policy.servers.values() for named in kinds.values() for entry in named.values()]
    priced = [entry for entry in entries if isinstance(entry, Price)]
    return {entry.permission for entry in priced} | {r.permission for entry in priced for r in entry.requires or ()}


def _unused_permissions(policy: Policy) -> list[Diagnostic]:
    """A granted permission no capability needs is a grant nobody reviewed the reach of."""

    if not policy.servers:
        return []
    required = _required_permissions(policy)
    granted = dict.fromkeys(permission for permissions in policy.roles.values() for permission in permissions)
    return [
        Diagnostic(
            "warning",
            "unused-permission",
            f"'{permission}' is granted, but no capability on any server requires it.",
        )
        for permission in granted
        if permission != "*" and permission not in required
    ]


def _wildcards(policy: Policy, servers: Mapping[str, Mapping[str, Capability]]) -> list[Diagnostic]:
    reached = [
        f"{server}/{capability.label}"
        for server, capabilities in servers.items()
        for capability in capabilities.values()
        if isinstance(capability.price, Price)
    ]
    return [
        Diagnostic(
            "note",
            "wildcard",
            f"Role '{role}' grants '*', which today reaches: {', '.join(reached) or 'nothing'}. "
            "Every capability priced later joins it.",
        )
        for role, permissions in policy.roles.items()
        if "*" in permissions
    ]


def _rule_warnings(policy: Policy) -> list[Diagnostic]:
    warnings: list[Diagnostic] = []
    for rule in policy.rules:
        match = rule.match
        if "sub" in match and "issuer" not in match:
            warnings.append(
                Diagnostic(
                    "warning",
                    "sub-without-issuer",
                    f"Rule '{rule.id}' matches sub '{match['sub']}' from any issuer. "
                    "A subject is only unique within its issuer: add one.",
                )
            )
        if ("email" in match or "domain" in match) and "issuer" not in match and not rule.deny:
            warnings.append(
                Diagnostic(
                    "note",
                    "email-without-issuer",
                    f"Rule '{rule.id}' trusts any issuer that verifies the email. Fine with one identity provider; "
                    "with more, add issuer, or name a privileged person by issuer and sub.",
                )
            )
    return warnings


def _provenance(policy: Policy, contracts: Mapping[str, Contract]) -> Provenance:
    policy_digest = digest_of(policy.document)
    contract_digests = {name: digest_of(contracts[name]) for name in sorted(contracts)}
    bundle: dict[str, Json] = {
        "schemaVersion": 1,
        "evaluator": EVALUATOR,
        "policy": policy_digest,
        "contracts": contract_digests,
    }
    return Provenance(policy_digest, contract_digests, digest_of(bundle))


def _decision_for(price: Entry | Literal["unassigned"], policy: Policy, identity: Identity) -> Decision:
    """Disabled and unassigned first, then the rules, then whether a person must also say yes."""

    if price == "unassigned":
        return Decision("deny", reason="unassigned")
    if price == OFF or not isinstance(price, Price):
        return Decision("deny", reason="disabled")
    explanation = policy.explain(identity)
    if explanation.denied_by is not None:
        return Decision("deny", reason="denied-by-rule", permission=price.permission, rule=explanation.denied_by.id)
    principal = explanation.principal
    if not principal.can(price.permission):
        return _not_held(price.permission, explanation)
    missing = tuple(r for r in price.requires or () if not principal.can(r.permission))
    if not price.approval:
        return Decision("allow", permission=price.permission, missing=missing)
    return Decision("require-approval", permission=price.permission, when=price.when, missing=missing)


def decision_at(decision: Decision, arguments: Mapping[str, Json] | None) -> Decision:
    """A decision for one call, with its own arguments.

    Denied when they meet a requirement the caller lacks, and allowed when a
    conditional approval does not ask about them.
    """

    if decision.effect == "deny":
        return decision
    lacked = next((r for r in decision.missing if approval_applies(r.when, arguments)), None)
    if lacked is not None:
        return Decision("deny", reason="no-permission", permission=lacked.permission)
    unasked = decision.when is not None and not approval_applies(decision.when, arguments)
    if decision.effect == "allow" or unasked:
        return Decision("allow", permission=decision.permission)
    return Decision("require-approval", permission=decision.permission, when=decision.when)


def _not_held(permission: str, explanation: Explanation) -> Decision:
    """Granted by a role, then capped: name the boundary that took it away."""

    granted = "*" in explanation.granted or permission in explanation.granted
    boundary = next((b for b in explanation.bounded_by if permission not in b.allow), None)
    if granted and boundary is not None:
        return Decision("deny", reason="outside-boundary", permission=permission, boundary=boundary.id)
    return Decision("deny", reason="no-permission", permission=permission)
