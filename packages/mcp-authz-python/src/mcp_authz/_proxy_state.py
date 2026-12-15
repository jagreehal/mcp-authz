"""The ``requestState`` a proxy hands the client in place of the upstream's.

A request that needs more input (an elicitation, a file upload) comes back as an
``input_required`` or ``upload_required`` result carrying ``requestState``, and the
client sends the same request again with it. The client can write anything
there, so the proxy seals what the upstream sent to the caller, the exact call
and the approval already given, and opens the seal on the retry. The upstream
only ever sees state it issued, for the call it issued it for, from the person
it issued it to, and the person who approved the call is not asked again.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt

from .canonical_json import Json
from .definitions import dumps_exact
from .policy import Principal

#: How long a client has to come back with the input asked for.
STATE_TTL = timedelta(minutes=30)
#: The method whose answers the proxy reads whole, and so can seal.
RESUMABLE = "tools/call"
#: The fields of a retry that change between rounds: everything else must match the first.
PER_ROUND = frozenset({"requestState", "inputResponses", "_meta"})
ASKS_FOR_INPUT = frozenset({"input_required", "upload_required"})


@dataclass(frozen=True, slots=True)
class Resumed:
    """What a sealed state carries: the upstream's own state, and who approved the call on an earlier round."""

    state: str | None = None
    approved_by: str | None = None


class StateSeal:
    """Seals under ``key``, or under a key made for this process: a state sealed by one instance opens only there."""

    def __init__(self, key: str | None, audience: str) -> None:
        if key is not None and len(key) < 32:
            raise ValueError("request_state_key must be at least 32 characters.")
        self._secret = secrets.token_bytes(32) if key is None else key.encode()
        self._audience = audience

    def seal(self, resumed: Resumed, principal: Principal, params: Mapping[str, Json]) -> str:
        claims: dict[str, Json] = {"call": _call_digest(principal, params)}
        if resumed.state is not None:
            claims["st"] = resumed.state
        if resumed.approved_by is not None:
            claims["by"] = resumed.approved_by
        expires = datetime.now(tz=timezone.utc) + STATE_TTL
        return jwt.encode({**claims, "aud": self._audience, "exp": expires}, self._secret, algorithm="HS256")

    def open(self, token: str, principal: Principal, params: Mapping[str, Json]) -> Resumed | str:
        """The state, or why it cannot be used for this call."""

        try:
            claims = jwt.decode(token, self._secret, algorithms=["HS256"], audience=self._audience)
        except jwt.PyJWTError:
            return "its requestState was not issued here, or has expired"
        state, by = claims.get("st"), claims.get("by")
        if claims.get("call") != _call_digest(principal, params) or not _optional_strings(state, by):
            return "its requestState was issued for another caller or another request"
        return Resumed(state, by)


def _optional_strings(*values: Json) -> bool:
    return all(value is None or isinstance(value, str) for value in values)


def retried_state(method: str, params: Mapping[str, Json]) -> str | None:
    """The ``requestState`` a retry carries, or ``None`` on a first request."""

    state = params.get("requestState") if method == RESUMABLE else None
    return state if isinstance(state, str) else None


def asks_again(result: Mapping[str, Json]) -> Resumed | None:
    """A result that asks the client to come back, read as the state it carries, if any."""

    state = result.get("requestState")
    if isinstance(state, str):
        return Resumed(state)
    return Resumed() if result.get("resultType") in ASKS_FOR_INPUT and state is None else None


def unsealed(payload: Mapping[str, Json], resumed: Resumed) -> bytes:
    """The request again, carrying the upstream's own state, or none, in place of the sealed one."""

    params = payload.get("params")
    kept = dict(params) if isinstance(params, Mapping) else {}
    kept.pop("requestState", None)
    if resumed.state is not None:
        kept["requestState"] = resumed.state
    return dumps_exact({**payload, "params": kept}).encode()


def _call_digest(principal: Principal, params: Mapping[str, Json]) -> str:
    """Who asks, and the params they ask with, as one digest that does not depend on key order."""

    kept = {key: value for key, value in params.items() if key not in PER_ROUND}
    text = dumps_exact([principal.issuer, principal.sub, RESUMABLE, _sorted(kept)])
    return base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def _sorted(value: Json) -> Json:
    if isinstance(value, list):
        return [_sorted(item) for item in value]
    if isinstance(value, Mapping):
        return {key: _sorted(value[key]) for key in sorted(value)}
    return value
