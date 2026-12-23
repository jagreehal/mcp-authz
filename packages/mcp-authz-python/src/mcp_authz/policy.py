"""Small deny-by-default, permission-based authorization policies."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, fields
from typing import Any, Literal

from .canonical_json import Json
from .conditions import Condition, parse_condition
from .identity import Identity

EVALUATOR = "mcp-authz-evaluator/3"
"""Names how rules are matched. A compiled bundle's digest includes it, so a new evaluator never shares a bundle id."""


@dataclass(frozen=True, slots=True)
class Requirement:
    """A further permission a call needs when its own arguments meet a condition: EU data needs `data:eu`."""

    permission: str
    when: tuple[Condition, ...]
    """Any one holding is enough, and so is one that cannot read its argument."""

    def as_json(self) -> dict[str, Json]:
        return {"permission": self.permission, "when": [condition.as_json() for condition in self.when]}


@dataclass(frozen=True, slots=True)
class Price:
    """What reaching one capability costs: a permission, and whether a person must also say yes."""

    permission: str
    approval: bool
    when: tuple[Condition, ...] | None = None
    """With `approval`, only calls whose arguments meet one of these need it."""
    requires: tuple[Requirement, ...] | None = None
    """Permissions a call also needs when its arguments meet their conditions."""


OFF: Literal["off"] = "off"
"""A capability switched off in the policy: nobody reaches it."""

Entry = Price | Literal["off"]

KINDS = (("tools", "tool"), ("prompts", "prompt"), ("resources", "resource"), ("skills", "skill"))
#: The kinds every server's normalised document carries; ``skills`` only when it prices one, so digests hold.
DOCUMENT_KINDS = KINDS[:3]

# A server name prefixes every tool a portal lists, joined with "__", so it may not hold one itself.
SERVER_NAME = re.compile(r"^[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*$")


@dataclass(frozen=True, slots=True)
class Principal:
    issuer: str
    sub: str
    email: str | None
    domain: str | None
    roles: tuple[str, ...]
    permissions: tuple[str, ...]
    client: str | None = None
    """The verified client (agent) acting for the caller, when the issuer is trusted to vouch for one."""
    actor: str | None = None
    """Who is acting for the subject, when a token exchange recorded one: the `act.sub` claim (RFC 8693)."""

    def can(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions


@dataclass(frozen=True, slots=True)
class MatchedRule:
    """One rule that matched, pointed back at the line an administrator edits."""

    id: str
    index: int
    match: Mapping[str, Any]
    roles: tuple[str, ...]
    deny: bool


@dataclass(frozen=True, slots=True)
class Boundary:
    """A ceiling: whoever it matches keeps only the permissions in `allow`. It never grants."""

    id: str
    index: int
    match: Mapping[str, Json]
    allow: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Explanation:
    """Why a principal came out the way it did."""

    principal: Principal
    matched: tuple[MatchedRule, ...]
    denied_by: MatchedRule | None
    granted: tuple[str, ...] = ()
    """What the roles grant, before any boundary."""
    bounded_by: tuple[Boundary, ...] = ()


@dataclass(frozen=True, slots=True)
class Facts:
    """The distinct facts a policy's matches ask about, by kind, folded as the matcher compares them."""

    issuers: tuple[str, ...]
    subs: tuple[str, ...]
    clients: tuple[str, ...]
    emails: tuple[str, ...]
    domains: tuple[str, ...]
    claims: tuple[tuple[str, str], ...]

    @staticmethod
    def of(*facts: Facts) -> Facts:
        """Every fact any of them asks about, once."""

        kinds = (field.name for field in fields(Facts))
        return Facts(*(tuple(dict.fromkeys(fact for each in facts for fact in getattr(each, kind))) for kind in kinds))


class Policy:
    """A validated policy callable."""

    def __init__(
        self,
        roles: Mapping[str, tuple[str, ...]],
        rules: tuple[_Rule, ...],
        permissions: tuple[str, ...],
        *,
        servers: Mapping[str, Mapping[str, Mapping[str, Entry]]],
        catalogue: tuple[str, ...] | None,
        boundaries: tuple[Boundary, ...] = (),
    ) -> None:
        self.roles = dict(roles)
        self.rules = rules
        self.boundaries = boundaries
        self.permissions = permissions
        self.servers: Mapping[str, Mapping[str, Mapping[str, Entry]]] = dict(servers)
        self.document: Json = _document(self.roles, rules, self.servers, catalogue, boundaries)
        self.facts = _facts([*(rule.match for rule in rules), *(boundary.match for boundary in boundaries)])

    def __call__(self, identity: Identity) -> Principal:
        return self.explain(identity).principal

    def explain(self, identity: Identity) -> Explanation:
        """The same decision, plus the rules that produced it.

        Nothing on the request path calls this. It answers "why can Alice do
        this", which the principal alone cannot, and it shares the one matcher
        so the answer can never disagree with the decision.
        """

        matched = tuple(rule for rule in self.rules if _matches(rule.match, identity))
        denied_by = next((rule for rule in matched if rule.deny), None)
        held_roles, granted = ((), ()) if denied_by else _held(matched, self.roles)
        bounded_by = tuple(boundary for boundary in self.boundaries if _matches(boundary.match, identity))
        principal = Principal(
            issuer=identity.issuer,
            sub=identity.sub,
            email=identity.email,
            domain=identity.domain,
            roles=held_roles,
            permissions=_within(granted, bounded_by),
            client=_named(identity.client),
            actor=_named(_walk(identity.claims, ("act", "sub"))),
        )
        return Explanation(
            principal=principal,
            matched=tuple(_matched_rule(rule) for rule in matched),
            denied_by=_matched_rule(denied_by) if denied_by else None,
            granted=granted,
            bounded_by=bounded_by,
        )


def _named(value: Json) -> str | None:
    """An agent's name when the token carries one: an absent one stays absent on every event, never written empty."""

    return value if isinstance(value, str) and value else None


def _held(matched: tuple[_Rule, ...], roles: Mapping[str, tuple[str, ...]]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The roles the matched rules give, and what those roles grant."""

    held = _unique(role for rule in matched for role in rule.roles)
    return held, _unique(permission for role in held for permission in roles[role])


def _within(granted: tuple[str, ...], boundaries: tuple[Boundary, ...]) -> tuple[str, ...]:
    """The grant, within every boundary: `*` becomes what the boundaries allow."""

    if not boundaries:
        return granted
    candidates = boundaries[0].allow if "*" in granted else granted
    return tuple(permission for permission in candidates if all(permission in b.allow for b in boundaries))


@dataclass(frozen=True, slots=True)
class _Rule:
    id: str
    index: int
    match: Mapping[str, Any]
    roles: tuple[str, ...]
    deny: bool


def _matched_rule(rule: _Rule) -> MatchedRule:
    return MatchedRule(id=rule.id, index=rule.index, match=rule.match, roles=rule.roles, deny=rule.deny)


def define_policy(spec: Mapping[str, Any]) -> Policy:
    """Validate and compile a plain JSON/YAML-shaped policy."""

    catalogue = _top_level(spec)
    known_permissions = set(catalogue) if catalogue is not None else None
    roles = _roles(spec["roles"], known_permissions)
    rules = tuple(_rule(raw_rule, index, roles) for index, raw_rule in enumerate(spec["rules"]))
    _reject_duplicate_ids(rules, "rule")

    # Without a catalogue, the roles are the catalogue: a price nobody can be granted is a typo or a gap.
    grantable = known_permissions or {permission for granted in roles.values() for permission in granted}
    reason = "no role grants it" if catalogue is None else "it is absent from the permission catalogue"
    boundaries = _boundaries(spec.get("boundaries", []), grantable, reason)
    _reject_duplicate_ids([*rules, *boundaries], "rule or boundary")
    servers = _servers(spec.get("servers", {}), grantable, reason)

    concrete = catalogue or _unique(
        permission for granted in roles.values() for permission in granted if permission != "*"
    )
    return Policy(roles, rules, concrete, servers=servers, catalogue=catalogue, boundaries=boundaries)


def _boundaries(raw: Json, grantable: set[str], reason: str) -> tuple[Boundary, ...]:
    if not isinstance(raw, list):
        raise ValueError("Policy 'boundaries' must be an array.")
    return tuple(_boundary(entry, index, grantable, reason) for index, entry in enumerate(raw))


def _boundary(raw: Json, index: int, grantable: set[str], reason: str) -> Boundary:
    at = f"Policy boundary {index}"
    if not isinstance(raw, Mapping):
        raise ValueError(f"{at} must be an object.")
    _known_fields(raw, {"id", "match", "allow"}, at)
    boundary_id = raw.get("id", f"boundaries[{index}]")
    if not isinstance(boundary_id, str) or not boundary_id:
        raise ValueError(f"{at} 'id' must be a non-empty string.")
    allow = _string_list(raw.get("allow"), f"{at} 'allow'")
    ungrantable = next((permission for permission in allow if permission not in grantable), None)
    if ungrantable is not None:
        raise ValueError(f"{at} allows '{ungrantable}', but {reason}.")
    return Boundary(boundary_id, index, _validate_match(raw.get("match", {}), at), allow)


def _top_level(spec: Mapping[str, Json]) -> tuple[str, ...] | None:
    """The document's shape, and its permission catalogue when it has one."""

    if not isinstance(spec, Mapping):
        raise ValueError("Policy must be an object.")
    _known_fields(spec, {"$schema", "version", "permissions", "roles", "rules", "servers", "boundaries"}, "Policy")
    version = spec.get("version", 1)
    if isinstance(version, bool) or version != 1:
        raise ValueError("Policy 'version' must be 1, the only document format there is.")
    if not isinstance(spec.get("roles"), Mapping):
        raise ValueError("Policy 'roles' must be an object.")
    if not isinstance(spec.get("rules"), list):
        raise ValueError("Policy 'rules' must be an array.")
    if "permissions" not in spec:
        return None
    catalogue = _string_list(spec["permissions"], "Policy 'permissions'")
    if "*" in catalogue:
        raise ValueError("Policy 'permissions' must name concrete permissions, not '*'.")
    return catalogue


def _roles(raw_roles: Mapping[str, Json], known: set[str] | None) -> dict[str, tuple[str, ...]]:
    roles: dict[str, tuple[str, ...]] = {}
    for role, raw_permissions in raw_roles.items():
        if not isinstance(role, str) or not role:
            raise ValueError("Policy role names must not be empty.")
        roles[role] = _role_permissions(role, raw_permissions, known)
    return roles


def _role_permissions(role: str, raw: Json, known: set[str] | None) -> tuple[str, ...]:
    permissions = _string_list(raw, f"Policy role '{role}'")
    if "*" in permissions and len(permissions) > 1:
        raise ValueError(f"Policy role '{role}' grants '*' and must not list redundant permissions.")
    unknown = next((p for p in permissions if p != "*" and known is not None and p not in known), None)
    if unknown is not None:
        raise ValueError(f"Policy role '{role}' grants '{unknown}', which is absent from the permission catalogue.")
    return permissions


def _rule(raw_rule: Json, index: int, roles: Mapping[str, tuple[str, ...]]) -> _Rule:
    at = f"Policy rule {index}"
    if not isinstance(raw_rule, Mapping):
        raise ValueError(f"{at} must be an object.")
    _known_fields(raw_rule, {"id", "match", "role", "deny"}, at)
    rule_id = raw_rule.get("id", f"rules[{index}]")
    if not isinstance(rule_id, str) or not rule_id:
        raise ValueError(f"{at} 'id' must be a non-empty string.")
    deny = raw_rule.get("deny", False)
    if not isinstance(deny, bool):
        raise ValueError(f"{at} 'deny' must be a boolean.")
    if not deny and "role" not in raw_rule:
        raise ValueError(f"{at} grants nothing: it needs a 'role' or 'deny: true'.")
    named_roles = _role_names(raw_rule, at)
    undefined = next((role for role in named_roles if role not in roles), None)
    if undefined is not None:
        raise ValueError(f"{at} names role '{undefined}', which is not defined.")
    return _Rule(rule_id, index, _validate_match(raw_rule.get("match", {}), at), named_roles, deny)


def _reject_duplicate_ids(rules: Sequence[_Rule | Boundary], what: str) -> None:
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise ValueError(f"Policy {what} id '{rule.id}' is used twice; ids name one {what} each.")
        seen.add(rule.id)


def _servers(raw: Json, grantable: set[str], reason: str) -> dict[str, dict[str, dict[str, Entry]]]:
    if not isinstance(raw, Mapping):
        raise ValueError("Policy 'servers' must be an object.")
    servers: dict[str, dict[str, dict[str, Entry]]] = {}
    for server, kinds in raw.items():
        if not isinstance(server, str) or not SERVER_NAME.match(server):
            raise ValueError(f"Policy server '{server}' must be letters and digits, joined by single '-' or '_'.")
        if not isinstance(kinds, Mapping):
            raise ValueError(f"Policy server '{server}' must be an object.")
        _known_fields(kinds, {field for field, _ in KINDS}, f"Policy server '{server}'")
        servers[server] = {
            kind: _entries(kinds.get(field, {}), f"Policy server '{server}' {field}", grantable, reason)
            for field, kind in KINDS
        }
        _reject_resource_conditions(server, servers[server]["resource"])
        _reject_read_requirements(server, "resource", servers[server]["resource"])
        _reject_skill_approvals(server, servers[server]["skill"])
        _reject_read_requirements(server, "skill", servers[server]["skill"])
    return servers


def _reject_read_requirements(server: str, kind: str, entries: Mapping[str, Entry]) -> None:
    """A requirement is judged on a call's arguments, and a read has none."""

    required = next((name for name, p in entries.items() if isinstance(p, Price) and p.requires is not None), None)
    if required is not None:
        raise ValueError(
            f"Policy server '{server}' {kind}s '{required}' has 'requires', but a read has no arguments to judge: "
            "price it with one permission."
        )


def _reject_skill_approvals(server: str, skills: Mapping[str, Entry]) -> None:
    """A skill is read, file by file, so there is no one call a person could be asked about."""

    approved = next((name for name, p in skills.items() if isinstance(p, Price) and p.approval), None)
    if approved is not None:
        raise ValueError(
            f"Policy server '{server}' skills '{approved}' asks for approval, but a skill is read file by file: "
            "price it with a permission or false."
        )


def _reject_resource_conditions(server: str, resources: Mapping[str, Entry]) -> None:
    """A resource read has no arguments, so a condition on one could never be judged."""

    conditional = next((name for name, p in resources.items() if isinstance(p, Price) and p.when), None)
    if conditional is not None:
        raise ValueError(
            f"Policy server '{server}' resources '{conditional}' has approval conditions, "
            "but a resource read has no arguments: use approval: 'always'."
        )


def _entries(raw: Json, at: str, grantable: set[str], reason: str) -> dict[str, Entry]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{at} must be an object.")
    entries: dict[str, Entry] = {}
    for name, raw_entry in raw.items():
        if not isinstance(name, str) or not name:
            raise ValueError(f"{at} has a capability with an empty name.")
        price = _price(raw_entry, f"{at} '{name}'")
        ungrantable = next((p for p in _named_permissions(price) if p not in grantable), None)
        if ungrantable is not None and "*" not in grantable:
            raise ValueError(f"{at} '{name}' requires '{ungrantable}', but {reason}.")
        entries[name] = price
    return entries


def _named_permissions(entry: Entry) -> list[str]:
    """Every permission a price names: its own, then each one only some arguments need."""

    if not isinstance(entry, Price):
        return []
    return [entry.permission, *(requirement.permission for requirement in entry.requires or ())]


def _price(raw: Json, at: str) -> Entry:
    if raw is False:
        return OFF
    if isinstance(raw, str) and raw:
        return _priced(Price(raw, approval=False), at)
    if not isinstance(raw, Mapping):
        raise _not_an_entry(at)
    when = _approval_when(raw.get("approval", "always"), at)
    permission = _entry_permission(raw)
    if permission is None:
        raise _not_an_entry(at)
    requires = _requires(raw["requires"], at) if "requires" in raw else None
    return _priced(Price(permission, "approval" in raw, when, requires), at)


def _not_an_entry(at: str) -> ValueError:
    return ValueError(
        f"{at} must be a permission, false, or {{ permission, approval: 'always' | {{ when: [conditions] }}, "
        "requires: [{ permission, when: [conditions] }] }."
    )


def _requires(raw: Json, at: str) -> tuple[Requirement, ...]:
    """The requirements of `requires: [...]`: at least one, each exactly `{ permission, when }`."""

    if not isinstance(raw, list) or not raw:
        raise _not_an_entry(at)
    return tuple(_requirement(item, at) for item in raw)


def _requirement(raw: Json, at: str) -> Requirement:
    if not isinstance(raw, Mapping) or set(raw) != {"permission", "when"}:
        raise _not_an_entry(at)
    permission = raw["permission"]
    if not isinstance(permission, str) or not permission:
        raise _not_an_entry(at)
    return Requirement(permission, _conditions(raw["when"], at))


def _entry_permission(raw: Mapping[str, Json]) -> str | None:
    """The permission of `{ permission, approval, requires }`, or nothing when it is not that shape."""

    permission = raw.get("permission")
    shaped = set(raw) <= {"permission", "approval", "requires"}
    return permission if shaped and isinstance(permission, str) and permission else None


def _approval_when(raw: Json, at: str) -> tuple[Condition, ...] | None:
    """The conditions of `{ when: [...] }`; None for 'always' or no approval."""

    if raw == "always":
        return None
    if not isinstance(raw, Mapping) or set(raw) != {"when"}:
        raise _not_an_entry(at)
    return _conditions(raw["when"], at)


def _conditions(raw: Json, at: str) -> tuple[Condition, ...]:
    if not isinstance(raw, list) or not raw:
        raise _not_an_entry(at)
    conditions = tuple(condition for condition in map(parse_condition, raw) if condition is not None)
    if len(conditions) != len(raw):
        raise _not_an_entry(at)
    return conditions


def _priced(price: Price, at: str) -> Price:
    if "*" in _named_permissions(price):
        raise ValueError(f"{at} must name a permission, not '*'.")
    return price


def _document(
    roles: Mapping[str, tuple[str, ...]],
    rules: Sequence[_Rule],
    servers: Mapping[str, Mapping[str, Mapping[str, Entry]]],
    catalogue: tuple[str, ...] | None,
    boundaries: tuple[Boundary, ...] = (),
) -> Json:
    """The policy as it was understood, which is what its digest names: the same in every language."""

    document: dict[str, Json] = {
        "version": 1,
        "roles": {role: list(permissions) for role, permissions in roles.items()},
        "rules": [
            {"id": rule.id, "match": dict(rule.match), "role": list(rule.roles), "deny": rule.deny} for rule in rules
        ],
        "servers": {server: _server_document(kinds) for server, kinds in servers.items()},
    }
    if catalogue is not None:
        document["permissions"] = list(catalogue)
    # Only when there are any, so a policy without boundaries keeps its digest.
    if boundaries:
        document["boundaries"] = [
            {"id": boundary.id, "match": dict(boundary.match), "allow": list(boundary.allow)} for boundary in boundaries
        ]
    return document


def _server_document(kinds: Mapping[str, Mapping[str, Entry]]) -> Json:
    document: dict[str, Json] = {
        field: {name: _entry_json(entry) for name, entry in kinds[kind].items()} for field, kind in DOCUMENT_KINDS
    }
    # Only when it prices one, so a policy without skills keeps its digest.
    if kinds.get("skill"):
        document["skills"] = {name: _entry_json(entry) for name, entry in kinds["skill"].items()}
    return document


def _entry_json(entry: Entry) -> Json:
    if entry == OFF:
        return False
    assert isinstance(entry, Price)
    if not entry.approval and entry.requires is None:
        return entry.permission
    # Each key only when it says something, so a policy without it keeps its digest.
    shaped: dict[str, Json] = {"permission": entry.permission}
    if entry.approval:
        shaped["approval"] = (
            "always" if entry.when is None else {"when": [condition.as_json() for condition in entry.when]}
        )
    if entry.requires is not None:
        shaped["requires"] = [requirement.as_json() for requirement in entry.requires]
    return shaped


def _known_fields(value: Mapping[str, Any], allowed: set[str], at: str) -> None:
    for key in value:
        if key not in allowed:
            raise ValueError(f"{at} has unknown field '{key}'.")


def _string_list(value: Any, at: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError(f"{at} must be an array of permission strings.")
    if any(not isinstance(entry, str) or not entry for entry in value):
        raise ValueError(f"{at} must be an array of non-empty permission strings.")
    return _unique(value)


def _role_names(rule: Mapping[str, Json], at: str) -> tuple[str, ...]:
    if "role" not in rule:
        return ()
    value = rule["role"]
    values = value if isinstance(value, list) else [value]
    if not values or any(not isinstance(role, str) or not role for role in values):
        raise ValueError(f"{at} 'role' must be a non-empty role name or array of role names.")
    return _unique(values)


def _validate_match(value: Any, at: str) -> Mapping[str, Any]:
    # A null match is refused, not read as absent: absent matches every caller.
    if not isinstance(value, Mapping):
        raise ValueError(f"{at} 'match' must be an object.")
    _known_fields(value, {"issuer", "sub", "client", "email", "domain", "claim"}, f"{at} match")
    for key in ("issuer", "sub", "client", "email", "domain"):
        if key in value and (not isinstance(value[key], str) or not value[key]):
            raise ValueError(f"{at} match '{key}' must be a non-empty string.")
    if "email" in value and "@" not in value["email"]:
        raise ValueError(f"{at} match 'email' must be an address with an '@'.")
    _validate_claims(value.get("claim", {}), at)
    return dict(value)


def _validate_claims(claims: Json, at: str) -> None:
    if not isinstance(claims, Mapping):
        raise ValueError(f"{at} match 'claim' must be an object.")
    if any(not path or not isinstance(expected, str) or not expected for path, expected in claims.items()):
        raise ValueError(f"{at} match claim entries must have non-empty string names and values.")


def _matches(match: Mapping[str, Any], identity: Identity) -> bool:
    email = _verified_email(identity)
    facts: dict[str, Callable[[str], bool]] = {
        "issuer": lambda expected: expected == identity.issuer,
        "sub": lambda expected: expected == identity.sub,
        # Set only when the verifier trusts the issuer to vouch for its clients.
        "client": lambda expected: expected == identity.client,
        # The part before the @ belongs to the mailbox owner (RFC 5321); only the domain folds.
        "email": lambda expected: email is not None and _normalise_email(email) == _fold("email", expected),
        # The verified email's domain. A Workspace's hd is a different fact: match it as a claim.
        "domain": lambda expected: email is not None and _email_domain(email) == _fold("domain", expected),
    }
    if not all(holds(match[field]) for field, holds in facts.items() if field in match):
        return False
    return all(_claim_holds(identity.claims, path, expected) for path, expected in match.get("claim", {}).items())


def _verified_email(identity: Identity) -> str | None:
    return identity.email if identity.email_verified and identity.email else None


def _fold(field: str, expected: str) -> str:
    """A match value as the matcher compares it, so two spellings of one fact count once."""

    if field == "email":
        return _normalise_email(expected)
    return expected.lower() if field == "domain" else expected


def _facts(matches: Sequence[Mapping[str, Json]]) -> Facts:
    def scalar(field: str) -> tuple[str, ...]:
        return _unique(_fold(field, str(match[field])) for match in matches if field in match)

    claims = tuple(dict.fromkeys(fact for match in matches for fact in _claim_facts(match)))
    return Facts(scalar("issuer"), scalar("sub"), scalar("client"), scalar("email"), scalar("domain"), claims)


def _claim_facts(match: Mapping[str, Json]) -> list[tuple[str, str]]:
    claims = match.get("claim")
    return [(path, str(value)) for path, value in claims.items()] if isinstance(claims, Mapping) else []


def _normalise_email(email: str) -> str:
    local, at, domain = email.rpartition("@")
    return f"{local}@{domain.lower()}" if at else email


def _email_domain(email: str) -> str | None:
    _, at, domain = email.rpartition("@")
    return domain.lower() if at else None


def _claim_holds(claims: Mapping[str, Json], path: str, expected: str) -> bool:
    actual = _claim_at(claims, path)
    return expected in actual if isinstance(actual, list) else actual == expected


def _claim_at(claims: Mapping[str, Json], path: str) -> str | list[str] | None:
    """A literal claim name first: namespaced claims an IdP emits are full of dots."""

    value: Json = claims[path] if path in claims else _walk(claims, path.split("."))
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return None


def _walk(value: Json, keys: Sequence[str]) -> Json:
    for key in keys:
        if isinstance(value, Mapping):
            value = value.get(key)
        elif isinstance(value, list) and key.isdigit() and int(key) < len(value):
            value = value[int(key)]
        else:
            return None
    return value


def _unique(values: Sequence[str] | Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))
