"""RFC 8785 (JSON Canonicalization Scheme), so a digest names the same policy in every language.

Sorting keys and calling json.dumps is not this: JCS sorts keys by UTF-16 code
unit, not by code point, and writes numbers the way ECMAScript does. Both are
done here, so a document hashed in Python names the same bytes as in TypeScript.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from typing import TypeAlias

Json: TypeAlias = None | bool | int | float | str | Sequence["Json"] | Mapping[str, "Json"]


def canonical_json(value: Json) -> str:
    """The canonical text of a JSON value."""

    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, (int, float)):
        return _number(float(value))
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, Mapping):
        members = sorted(value.items(), key=lambda item: _utf16(item[0]))
        return "{" + ",".join(f"{_string(key)}:{canonical_json(item)}" for key, item in members) + "}"
    return "[" + ",".join(canonical_json(item) for item in value) + "]"


def digest_of(value: Json) -> str:
    """`sha256:<hex>` of the canonical form."""

    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _utf16(text: str) -> bytes:
    return text.encode("utf-16-be", "surrogatepass")


def _string(text: str) -> str:
    if any(0xD800 <= ord(character) <= 0xDFFF for character in text):
        raise ValueError("JCS refuses a string holding a lone surrogate: it is not valid Unicode.")
    # json.dumps escapes the characters RFC 8785 escapes, in the same form, once
    # told to leave the rest of Unicode alone.
    return json.dumps(text, ensure_ascii=False)


def _number(number: float) -> str:
    """ECMAScript's Number serialisation, which RFC 8785 adopts."""

    if not math.isfinite(number):
        raise ValueError(f"JCS has no form for {number}: only finite numbers are JSON.")
    if number == 0:
        return "0"
    sign = "-" if number < 0 else ""
    digits, point = _shortest_digits(abs(number))
    return sign + _lay_out(digits, point)


def _shortest_digits(number: float) -> tuple[str, int]:
    """The fewest significant digits that read back as `number`, and where the decimal point falls after them.

    repr gives the shortest round-trip text, as ECMAScript's algorithm does; this
    only takes it apart.
    """

    mantissa, _, exponent = repr(number).partition("e")
    whole, _, fraction = mantissa.partition(".")
    written = whole + fraction
    leading_zeros = len(written) - len(written.lstrip("0"))
    point = len(whole) + int(exponent or 0) - leading_zeros
    return written.strip("0") or "0", point


def _lay_out(digits: str, point: int) -> str:
    """ECMAScript's four layouts (Number::toString, step 6 onwards)."""

    if len(digits) <= point <= 21:
        return digits + "0" * (point - len(digits))
    if 0 < point <= 21:
        return digits[:point] + "." + digits[point:]
    if -6 < point <= 0:
        return "0." + "0" * -point + digits
    head = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
    return f"{head}e{point - 1:+d}"
