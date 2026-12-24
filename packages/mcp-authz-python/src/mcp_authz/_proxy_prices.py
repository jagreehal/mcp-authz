"""What one server's compiled policy charges for each capability, read once when the proxy starts."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from mcp import UriTemplate

from .canonical_json import Json
from .compile import Capability, CompiledPolicy, skill_covers
from .conditions import Condition, approval_applies
from .policy import Price, Requirement

INVOCATION_METHODS = ("tools/call", "prompts/get", "resources/read")
#: The invocations that carry arguments a requirement can judge.
ARGUMENT_METHODS = ("tools/call", "prompts/get")
COMPLETION = "completion/complete"
RESOURCE_KINDS = ("resource", "resource-template")
#: What a read is priced by: a resource at its URI or template, or a skill over its folder.
READ_KINDS = (*RESOURCE_KINDS, "skill")


class ResourceEntry:
    """One ``resource:`` or ``skill:`` label and the URIs it covers."""

    def __init__(self, label: str, uri: str) -> None:
        self.label = label
        self._uri = uri
        self.skill = label.startswith("skill:")
        self._template = UriTemplate.parse(uri) if not self.skill and UriTemplate.is_template(uri) else None

    @property
    def templated(self) -> bool:
        return self._template is not None

    def matches(self, uri: str) -> bool:
        if self.skill:
            return skill_covers(self._uri, uri)
        # A template names every URI it covers, so it is held to the template
        # it is, not expanded as if its braces were literal characters.
        if UriTemplate.is_template(uri):
            return self._template is not None and uri == self._uri
        if self._template is None:
            return uri == self._uri
        return self._template.match(uri) is not None


@dataclass(frozen=True, slots=True)
class Prices:
    #: Each reachable label's permission.
    permissions: Mapping[str, str]
    #: Each label that needs a person, and the conditions on its arguments when only some calls do.
    approvals: Mapping[str, tuple[Condition, ...] | None]
    #: Labels some of whose calls need a further permission, judged on their arguments.
    requirements: Mapping[str, tuple[Requirement, ...]]
    #: Priced resources with their permissions, exact URIs before templates, so a
    #: resource registered at its own address is never answered by a template
    #: that happens to span it.
    resources: tuple[tuple[ResourceEntry, str], ...]
    #: Resources nobody may read: a URI one of them covers stays refused, whatever else covers it.
    closed: tuple[ResourceEntry, ...]

    def covering(self, uri: str) -> list[tuple[str, str]]:
        """Each priced label covering a URI, with its permission. Inside a skill's folder, only skills."""

        by_skill = self._in_skill(uri)
        return [
            (entry.label, permission)
            for entry, permission in self.resources
            if entry.matches(uri) and (entry.skill or not by_skill)
        ]

    def closed_over(self, method: str, name: str) -> str | None:
        """The turned-off resource covering a read's URI, if any. Inside a skill's folder, only skills."""

        if method != "resources/read":
            return None
        by_skill = self._in_skill(name)
        return next((e.label for e in self.closed if e.matches(name) and (e.skill or not by_skill)), None)

    def skill_of(self, uri: str) -> str | None:
        """The priced skill whose folder holds this URI, when one does."""

        return next((entry.label for entry, _ in self.resources if entry.skill and entry.matches(uri)), None)

    def _in_skill(self, uri: str) -> bool:
        # The skill alone decides inside its folder: the resources a skills
        # server also lists there are the same files.
        entries = [*(entry for entry, _ in self.resources), *self.closed]
        return any(entry.skill and entry.matches(uri) for entry in entries)

    def approval_needed(self, method: str, labels: Sequence[str], arguments: Json) -> str | None:
        """The label whose price asks a person about this call, with its own arguments, if any.

        A call whose arguments meet no condition goes straight through; one the
        conditions cannot read waits.
        """

        if method not in INVOCATION_METHODS:
            return None
        given = _object(arguments)
        return next((label for label in labels if self._waits(label, given)), None)

    def required(self, method: str, labels: Sequence[str], arguments: Json) -> tuple[str, ...]:
        """The further permissions this call's own arguments ask for.

        Arguments a condition cannot read ask for them too: what cannot be
        judged is not let through. A completion runs the prompt's handler
        without being a call of it, so it has no arguments to judge and asks
        for every one.
        """

        if method not in (*ARGUMENT_METHODS, COMPLETION):
            return ()
        called = method != COMPLETION
        given = _object(arguments)
        requirements = (requirement for label in labels for requirement in self.requirements.get(label, ()))
        return tuple(r.permission for r in requirements if not called or approval_applies(r.when, given))

    def lacked(self, method: str, labels: Sequence[str], arguments: Json, can: Callable[[str], bool]) -> str | None:
        """A permission this call's own arguments ask for and the caller lacks, if any."""

        return next((p for p in self.required(method, labels, arguments) if not can(p)), None)

    def _waits(self, label: str, arguments: Mapping[str, Json] | None) -> bool:
        if label not in self.approvals:
            return False
        conditions = self.approvals[label]
        return conditions is None or approval_applies(conditions, arguments)


def _object(arguments: Json) -> Mapping[str, Json] | None:
    """A call's arguments when they are an object, numbers kept exactly as written."""

    return arguments if isinstance(arguments, Mapping) else None


def prices_of(compiled: CompiledPolicy, server: str) -> Prices:
    """What the proxy enforces on one server, failing on anything that would leave a request unsafe to price."""

    capabilities = list(_served(compiled, server).values())
    priced = [(c, c.price) for c in capabilities if isinstance(c.price, Price)]
    _require_uris([c for c, _ in priced])
    return Prices(
        permissions={c.label: price.permission for c, price in priced},
        approvals={c.label: price.when for c, price in priced if price.approval},
        requirements=_requirements(priced),
        resources=_priced_resources(priced),
        closed=tuple(_entries(c for c in capabilities if not isinstance(c.price, Price))),
    )


def _served(compiled: CompiledPolicy, server: str) -> Mapping[str, Capability]:
    if not isinstance(compiled, CompiledPolicy):
        raise TypeError(
            "McpProxy serves only a policy compile_policy produced: pass the value of a successful compile."
        )
    capabilities = compiled.servers.get(server)
    if capabilities is None:
        raise ValueError(
            f"The compiled policy has no server '{server}'. It has: {', '.join(compiled.servers) or 'none'}."
        )
    return capabilities


def _require_uris(priced: list[Capability]) -> None:
    """A proxy prices a read by its URI, so a priced resource recorded without one could never be read safely."""

    unlocated = [c.label for c in priced if c.kind in RESOURCE_KINDS and c.uri is None]
    if unlocated:
        raise ValueError(
            "A proxy authorizes resources/read by URI, and these priced resources carry none:\n"
            + "\n".join(f"  {label}" for label in unlocated)
            + "\n\nTheir recorded definitions carry no uri or uriTemplate. Record the server again with "
            "mcp-contract record."
        )


def _requirements(priced: list[tuple[Capability, Price]]) -> dict[str, tuple[Requirement, ...]]:
    return {c.label: price.requires for c, price in priced if price.requires is not None}


def _priced_resources(priced: list[tuple[Capability, Price]]) -> tuple[tuple[ResourceEntry, str], ...]:
    located = [(_entry(c), price.permission) for c, price in priced]
    resources = [(entry, permission) for entry, permission in located if entry is not None]
    return tuple(sorted(resources, key=lambda pair: pair[0].templated))


def _entries(capabilities: Iterable[Capability]) -> list[ResourceEntry]:
    return [entry for c in capabilities if (entry := _entry(c)) is not None]


def _entry(capability: Capability) -> ResourceEntry | None:
    if capability.kind not in READ_KINDS or capability.uri is None:
        return None
    return ResourceEntry(capability.label, capability.uri)
