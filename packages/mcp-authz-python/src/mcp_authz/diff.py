"""Who gains or loses access between two compiled policies.

The TypeScript `diffPolicy`, class for class. Both policies decide from the
answers to a list of facts, so trying every combination of answers one
identity could give covers every identity. The only constraints are certain
ones (one issuer, one subject, one verified email and its domain), so a
combination no token could produce can only cause a spurious "expanded",
never a false "unchanged". Past `limit` classes the answer is
"indeterminate", which `introduces_access` treats as an expansion.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import product
from typing import Literal, NamedTuple

from .canonical_json import Json
from .compile import CompiledPolicy, Decision
from .conditions import approval_applies, argument_witness_count, argument_witnesses, unused_string
from .identity import Identity
from .policy import Facts

Status = Literal["unchanged", "restricted", "expanded", "indeterminate"]

RANK = {"deny": 0, "require-approval": 1, "allow": 2}
OTHER = "mcp-authz-unnamed"
DEFAULT_LIMIT = 2**16


@dataclass(slots=True)
class AccessChange:
    server: str
    label: str
    before: Decision
    after: Decision
    witness: Identity
    classes: int = 1
    arguments: Mapping[str, Json] | None = None
    """For a change that depends on the call's arguments: arguments it applies to."""

    @property
    def move(self) -> str:
        return f"{self.server}/{self.label} {self.before.effect} -> {self.after.effect}"


@dataclass(frozen=True, slots=True)
class AccessDiff:
    status: Status
    classes: int
    added: tuple[AccessChange, ...] = field(default=())
    removed: tuple[AccessChange, ...] = field(default=())

    @property
    def exhaustive(self) -> bool:
        return self.status != "indeterminate"


def diff_policy(before: CompiledPolicy, after: CompiledPolicy, *, limit: int = DEFAULT_LIMIT) -> AccessDiff:
    facts = _facts_of((before, after))
    changes = None if _classes(facts) > limit else _changes(before, after, facts, limit)
    if changes is None:
        return AccessDiff("indeterminate", _classes(facts))

    added: dict[str, AccessChange] = {}
    removed: dict[str, AccessChange] = {}
    for change in changes:
        _record(added if RANK[change.after.effect] > RANK[change.before.effect] else removed, change)

    if added:
        return AccessDiff("expanded", _classes(facts), tuple(added.values()), tuple(removed.values()))
    status: Status = "restricted" if removed else "unchanged"
    return AccessDiff(status, _classes(facts), removed=tuple(removed.values()))


def _changes(before: CompiledPolicy, after: CompiledPolicy, facts: Facts, limit: int) -> list[AccessChange] | None:
    """Every decision that differs, per identity class and capability.

    None when some capability has too many argument combinations to try.
    """

    labels = _labels_of((before, after))
    changes: list[AccessChange] = []
    for witness in _witnesses(facts):
        for server, label in labels:
            moves = _argument_changes(
                before.decide(witness, server, label), after.decide(witness, server, label), limit=limit
            )
            if moves is None:
                return None
            changes.extend(AccessChange(server, label, was, now, witness, arguments=args) for was, now, args in moves)
    return changes


def introduces_access(diff: AccessDiff) -> bool:
    """Whether `--no-new-access` must fail: anything but a finished analysis that found nothing widened."""

    return diff.status not in ("unchanged", "restricted")


def _at_arguments(decision: Decision, args: Mapping[str, Json]) -> Decision:
    """A conditional approval the arguments do not meet is an allow."""

    if decision.effect == "require-approval" and decision.when and not approval_applies(decision.when, args):
        return Decision("allow", permission=decision.permission)
    return decision


def _argument_changes(
    was: Decision, now: Decision, *, limit: int
) -> list[tuple[Decision, Decision, Mapping[str, Json] | None]] | None:
    """Where two decisions differ, trying each argument value their conditions tell apart; None past `limit`."""

    conditions = [*(was.when or ()), *(now.when or ())]
    if not conditions:
        return [] if was.effect == now.effect else [(was, now, None)]
    # Counted first: the combinations multiply across arguments, and are only built when few enough.
    if argument_witness_count(conditions) > limit:
        return None
    moves = ((_at_arguments(was, args), _at_arguments(now, args), args) for args in argument_witnesses(conditions))
    return [(before, after, args) for before, after, args in moves if before.effect != after.effect]


def _record(bucket: dict[str, AccessChange], change: AccessChange) -> None:
    seen = bucket.get(change.move)
    if seen is None:
        bucket[change.move] = change
    else:
        seen.classes += 1


def _unique(values: Iterator[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def _facts_of(policies: Sequence[CompiledPolicy]) -> Facts:
    return Facts.of(*(compiled.policy.facts for compiled in policies))


def _classes(facts: Facts) -> int:
    mailboxes = 1 + len(facts.emails) + len(facts.domains)
    scalars = (len(facts.issuers) + 1) * (len(facts.subs) + 1) * (len(facts.clients) + 1)
    return scalars * mailboxes * (1 << len(facts.claims))


def _labels_of(policies: Sequence[CompiledPolicy]) -> list[tuple[str, str]]:
    return sorted(
        {(server, label) for compiled in policies for server, labels in compiled.servers.items() for label in labels}
    )


Mailbox = tuple[str | None, str | None]


def _mailboxes(facts: Facts) -> list[Mailbox]:
    """No verified email; each named email (which fixes its domain); someone else at each named domain."""

    return [
        (None, None),
        *((email, email.rpartition("@")[2]) for email in facts.emails),
        *((None, domain) for domain in facts.domains),
    ]


def _witnesses(facts: Facts) -> Iterator[Identity]:
    """One identity per class."""

    issuers: list[str | None] = [None, *facts.issuers]
    subs: list[str | None] = [None, *facts.subs]
    clients: list[str | None] = [None, *facts.clients]
    for issuer, sub, client, mailbox in product(issuers, subs, clients, _mailboxes(facts)):
        for held in product((False, True), repeat=len(facts.claims)):
            claims = _claims(fact for fact, on in zip(facts.claims, held, strict=True) if on)
            yield _witness(facts, Scalars(issuer, sub, client), mailbox, claims)


class Scalars(NamedTuple):
    """One class's issuer, subject and client; None is "one no rule names"."""

    issuer: str | None
    sub: str | None
    client: str | None


def _witness(facts: Facts, scalars: Scalars, mailbox: Mailbox, claims: Mapping[str, str | list[str]]) -> Identity:
    """An identity that answers each fact as this class does. A value no rule names stands in for "anyone else"."""

    email, domain = mailbox
    address = email or (None if domain is None else _stranger_at(domain, facts.emails))
    return Identity(
        issuer=scalars.issuer or unused_string(f"https://{OTHER}.invalid", facts.issuers),
        sub=scalars.sub or unused_string(OTHER, facts.subs),
        email=address,
        email_verified=address is not None,
        claims=claims,
        client=scalars.client,
    )


def _stranger_at(domain: str, emails: Sequence[str]) -> str:
    """A local part no rule names, so the witness at a domain matches no one's email rule by accident."""

    local = "someone"
    while f"{local}@{domain}" in emails:
        local += "-else"
    return f"{local}@{domain}"


def _claims(held: Iterator[tuple[str, str]]) -> Mapping[str, str | list[str]]:
    by_path: dict[str, list[str]] = {}
    for path, value in held:
        by_path.setdefault(path, []).append(value)
    # A literal claim name is read before a dotted path, so writing each path literally reaches it.
    return {path: values if len(values) > 1 else values[0] for path, values in by_path.items()}
