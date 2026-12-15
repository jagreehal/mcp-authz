"""Validate MCP routing headers before using them for OAuth scope selection."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from mcp.shared.inbound import (
    NAME_BEARING_METHODS,
    InboundLadderRejection,
    classify_inbound_request,
    decode_header_value,
)
from mcp_types.jsonrpc import HEADER_MISMATCH

from .canonical_json import Json

#: Methods the SDK does not yet name in `Mcp-Name`: a task is named by its id.
TASK_METHODS = {"tasks/get": "taskId", "tasks/update": "taskId", "tasks/cancel": "taskId"}


@dataclass(frozen=True, slots=True)
class ScopedRoute:
    kind: Literal["modern", "legacy", "reject"]
    method: str | None = None
    name: str | None = None
    code: int | None = None


def classify_scoped_request(headers: Mapping[str, str], body: Any, *, http_method: str = "POST") -> ScopedRoute:
    """Return only route information that is safe to influence authorization."""

    if http_method.upper() != "POST":
        return ScopedRoute("legacy")
    folded = {key.casefold(): value for key, value in headers.items()}
    if "mcp-protocol-version" not in folded:
        return ScopedRoute("legacy")
    if not isinstance(body, Mapping):
        return ScopedRoute("reject", code=-32020)

    outcome = classify_inbound_request(body, headers=folded)
    if isinstance(outcome, InboundLadderRejection):
        return ScopedRoute("reject", code=outcome.code)
    method = body.get("method")
    if not isinstance(method, str):
        return ScopedRoute("reject", code=-32020)
    name = _named(method, body.get("params"))
    if _misnamed_task(method, name, folded):
        return ScopedRoute("reject", code=HEADER_MISMATCH)
    return ScopedRoute("modern", method=method, name=name)


def _named(method: str, params: Json) -> str | None:
    """The name a method carries in its params, or `None` when it names nothing by a string."""

    source = NAME_BEARING_METHODS.get(method) or TASK_METHODS.get(method)
    name = params.get(source) if source is not None and isinstance(params, Mapping) else None
    return name if isinstance(name, str) else None


def _misnamed_task(method: str, task_id: str | None, headers: Mapping[str, str]) -> bool:
    """The SDK's ladder holds its own methods to Mcp-Name; a task's id is held to it here, the same way."""

    return method in TASK_METHODS and task_id is not None and decode_header_value(headers.get("mcp-name")) != task_id
