"""When a call needs a person's approval, judged on its own arguments.

Approval is asked when any condition holds. A condition that cannot read its
argument (missing, or the wrong type) holds too: what it cannot judge, a person
does. Conditions compare one top-level argument with literal values, so the
analysis can try every value they distinguish and diff stays exhaustive.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from .canonical_json import Json

Op = Literal["above", "below", "equals", "in"]
Scalar = str | int | float | bool
OPS: tuple[Op, ...] = ("above", "below", "equals", "in")
_ARGUMENT = re.compile(r"^[A-Za-z_][\w-]*$")
OTHER = "mcp-authz:other"


@dataclass(frozen=True, slots=True)
class Condition:
    argument: str
    op: Op
    value: Scalar | tuple[str | int | float, ...]

    def as_json(self) -> dict[str, Json]:
        value: Json = list(self.value) if isinstance(self.value, tuple) else self.value
        return {"argument": self.argument, self.op: value}


def _is_number(value: Json) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def _valid(op: Op, value: Json) -> bool:
    if op in ("above", "below"):
        return _is_number(value)
    if op == "equals":
        return isinstance(value, str | bool) or _is_number(value)
    return isinstance(value, list) and bool(value) and all(isinstance(v, str) or _is_number(v) for v in value)


def _argument_and_op(raw: Json) -> tuple[str, Op] | None:
    """The argument a condition reads and its one comparison, when `raw` names exactly those."""

    if not isinstance(raw, Mapping) or len(raw) != 2:
        return None
    argument = raw.get("argument")
    op = next((op for op in OPS if op in raw), None)
    if not isinstance(argument, str) or not _ARGUMENT.match(argument) or op is None:
        return None
    return argument, op


def parse_condition(raw: Json) -> Condition | None:
    """A condition, or nothing when `raw` is not exactly one."""

    shape = _argument_and_op(raw)
    if shape is None or not isinstance(raw, Mapping) or not _valid(shape[1], raw[shape[1]]):
        return None
    argument, op = shape
    value = raw[op]
    if isinstance(value, list):
        return Condition(argument, op, tuple(v for v in value if isinstance(v, str | int | float)))
    assert isinstance(value, str | int | float | bool)
    return Condition(argument, op, value)


def _number_of(value: Json) -> float | None:
    return float(value) if _is_number(value) and isinstance(value, int | float) else None


def _same(value: Json, expected: Scalar) -> bool:
    if _is_number(expected):
        return _number_of(value) == expected
    return type(value) is type(expected) and value == expected


def condition_holds(condition: Condition, args: Mapping[str, Json] | None) -> bool:
    value = None if args is None else args.get(condition.argument)
    if condition.op in ("above", "below"):
        number = _number_of(value)
        threshold = condition.value
        assert isinstance(threshold, int | float)
        if number is None:
            return True
        return number > threshold if condition.op == "above" else number < threshold
    if value is None:
        return True
    expected = condition.value if isinstance(condition.value, tuple) else (condition.value,)
    return any(_same(value, candidate) for candidate in expected)


def approval_applies(conditions: Sequence[Condition], args: Mapping[str, Json] | None) -> bool:
    return any(condition_holds(condition, args) for condition in conditions)


def unused_string(base: str, taken: Sequence[Json]) -> str:
    """A string none of `taken` is, so it stands for "anything else"."""

    value = base
    while value in taken:
        value += "-else"
    return value


def _named(condition: Condition) -> list[Json]:
    """The literal values an `equals` or `in` condition names; none for a threshold."""

    if condition.op in ("above", "below"):
        return []
    return list(condition.value) if isinstance(condition.value, tuple) else [condition.value]


def _points(condition: Condition) -> list[float]:
    """Where a condition's answer can change along the number line."""

    values = [condition.value] if condition.op in ("above", "below") else _named(condition)
    return [float(v) for v in values if isinstance(v, int | float) and not isinstance(v, bool)]


def _numbers_around(points: list[float]) -> list[Json]:
    """One number from each interval the points cut the line into: each point, each midpoint, one past each end."""

    if not points:
        return []
    ordered = sorted(set(points))
    between = [(low + high) / 2 for low, high in zip(ordered, ordered[1:], strict=False)]
    return [ordered[0] - 1, *ordered, *between, ordered[-1] + 1]


def _candidates(conditions: Sequence[Condition]) -> list[Json]:
    """Each value of one argument that sits on a different side of some condition."""

    named = [value for condition in conditions for value in _named(condition)]
    points = [point for condition in conditions for point in _points(condition)]
    return [None, *_numbers_around(points), *named, unused_string(OTHER, named)]


def _distinct(values: list[Json]) -> list[Json]:
    # 1 and True are one dict key in Python and two values in JSON: keep both.
    seen: list[tuple[str, Json]] = []
    for value in values:
        if (type(value).__name__, value) not in seen:
            seen.append((type(value).__name__, value))
    return [value for _, value in seen]


def _values_by_argument(conditions: Sequence[Condition]) -> dict[str, list[Json]]:
    """Each value that sits on a different side of some condition, per argument."""

    by_argument: dict[str, list[Condition]] = {}
    for condition in conditions:
        by_argument.setdefault(condition.argument, []).append(condition)
    return {argument: _distinct(_candidates(about)) for argument, about in by_argument.items()}


def argument_witness_count(conditions: Sequence[Condition]) -> int:
    """How many witnesses `argument_witnesses` would build, counted without building them."""

    return math.prod(len(candidates) for candidates in _values_by_argument(conditions).values())


def argument_witnesses(conditions: Sequence[Condition]) -> list[dict[str, Json]]:
    """Every combination of argument values these conditions tell apart; an absent argument is one of them."""

    values = _values_by_argument(conditions)
    witnesses: list[dict[str, Json]] = [{}]
    for argument, candidates in values.items():
        witnesses = [{**witness, argument: value} for witness in witnesses for value in candidates]
    return [{key: value for key, value in witness.items() if value is not None} for witness in witnesses]
