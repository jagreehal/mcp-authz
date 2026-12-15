import json
from pathlib import Path
from typing import TypedDict

import pytest

from mcp_authz.canonical_json import canonical_json, digest_of

VECTORS = Path(__file__).parents[3] / "conformance" / "v2" / "canonicalisation" / "rfc8785.json"


class Vector(TypedDict):
    name: str
    input: str
    output: str


def vectors() -> list[Vector]:
    cases = json.loads(VECTORS.read_text())["cases"]
    return [Vector(name=case["name"], input=case["input"], output=case["output"]) for case in cases]


def test_rfc8785_vectors() -> None:
    cases = vectors()
    assert cases
    for case in cases:
        assert canonical_json(json.loads(case["input"])) == case["output"], case["name"]


def test_keys_sort_by_utf16_code_unit_not_code_point() -> None:
    # U+1F600 is D83D DE00 in UTF-16, which sorts before U+FB33 there and after it by code point.
    assert canonical_json({"\ufb33": 1, "\U0001f600": 2}) == '{"\U0001f600":2,"\ufb33":1}'


def test_numbers_print_as_ecmascript_prints_them() -> None:
    assert [canonical_json(n) for n in (1, -0.0, 1e21, 1e-7, 123e-20, 0.1, 100, 1.5e300)] == [
        "1",
        "0",
        "1e+21",
        "1e-7",
        "1.23e-18",
        "0.1",
        "100",
        "1.5e+300",
    ]


def test_refuses_what_json_cannot_hold() -> None:
    with pytest.raises(ValueError, match="only finite numbers"):
        canonical_json(float("nan"))
    with pytest.raises(ValueError, match="lone surrogate"):
        canonical_json("\ud800")


def test_digest_ignores_key_order() -> None:
    assert digest_of({"a": 1, "b": [True, None]}) == digest_of({"b": [True, None], "a": 1})
    assert digest_of({"a": 1}).startswith("sha256:")
