"""What a request to the proxy asks for, read off its body and held to its routing headers.

The capability is named in the body, not trustworthily in a header, so deciding
its permission means reading it. A request this cannot read, or whose headers
and body disagree, is refused before anything is priced.
"""

from __future__ import annotations

import json
from collections.abc import Mapping

from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from ._asgi import Scope, Send
from ._proxy_prices import INVOCATION_METHODS
from ._proxy_record import LISTING_FIELDS
from ._proxy_tasks import TASK_METHODS
from ._proxy_wire import DuplicateKeyError, Result, legacy, protocol_error, request_id_of, unique_keys
from .canonical_json import Json
from .definitions import loads_exact
from .routing import classify_scoped_request

#: A skill, or a folder of one, is reached by its URI, and read as the files under it are.
READ_BY_URI = frozenset({"skills/get", "resources/directory/read"})
#: Everything this forwards. The upstream answers on a credential that outranks
#: every caller, so a method this does not know how to price is one it cannot
#: vouch for: it is refused rather than inheriting that credential.
ALLOWED_REQUESTS = frozenset(
    {
        "server/discover",
        "ping",
        *LISTING_FIELDS,
        *INVOCATION_METHODS,
        *READ_BY_URI,
        *TASK_METHODS,
        "completion/complete",
        "subscriptions/listen",
    }
)
ALLOWED_NOTIFICATIONS = frozenset({"notifications/cancelled", "notifications/progress"})

Target = tuple[str, str | None]


async def classify(scope: Scope, send: Send, body: bytes) -> tuple[str, Result] | None:
    """The method and its params, or ``None`` once a refusal was sent.

    The bearer gate has already run by the time this does, so the cap on the
    body bounds an authenticated caller rather than anyone who can reach the port.
    """

    headers = {key.decode("latin-1"): value.decode("latin-1") for key, value in scope.get("headers", ())}
    payload = await _parsed(send, headers.get("content-type", ""), body)
    if payload is None:
        return None
    method = await _method_of(send, payload)
    if method is None or not await _routed(scope, send, headers, payload, method):
        return None
    params = payload.get("params")
    return method, params if isinstance(params, Mapping) else {}


async def _parsed(send: Send, content_type: str, body: bytes) -> Result | None:
    """The JSON-RPC message, or ``None`` once a refusal was sent."""

    if "application/json" not in content_type and "+json" not in content_type:
        await protocol_error(send, 415, -32000, "This proxy authorizes an application/json body.")
        return None
    try:
        # Numbers exact, so the arguments checked are the ones forwarded.
        payload = loads_exact(body or b"null", object_pairs_hook=unique_keys)
    except DuplicateKeyError:
        # Two readers of the same bytes can take different values for a
        # repeated key, so what this priced may not be what the upstream runs.
        await protocol_error(send, 400, -32600, "Invalid Request: the body repeats a key in one object.")
        return None
    except json.JSONDecodeError:
        await protocol_error(send, 400, -32700, "Parse error: the request body is not valid JSON")
        return None
    if not isinstance(payload, Mapping) or not isinstance(payload.get("method"), str):
        await protocol_error(
            send, 400, -32600, "Invalid Request: no JSON-RPC method to route on.", request_id_of(payload)
        )
        return None
    return payload


async def _method_of(send: Send, payload: Result) -> str | None:
    """The method, when this proxy forwards it; ``None`` once a refusal was sent."""

    method = payload.get("method")
    allowed = ALLOWED_NOTIFICATIONS if "id" not in payload else ALLOWED_REQUESTS
    if isinstance(method, str) and method in allowed:
        return method
    await protocol_error(
        send, 400, -32601, f"Method not found: this proxy does not forward {method}.", request_id_of(payload)
    )
    return None


async def _routed(scope: Scope, send: Send, headers: Mapping[str, str], payload: Result, method: str) -> bool:
    """Whether the routing headers hold the body to what it says it is; sends the refusal when not."""

    if "id" not in payload:
        # The 2026-07-28 revision defines no envelope for a notification
        # POST, so the routing headers are what there is to hold it to.
        folded = {key.casefold(): value for key, value in headers.items()}
        if folded.get("mcp-protocol-version") in MODERN_PROTOCOL_VERSIONS and folded.get("mcp-method") == method:
            return True
        await legacy(send, None)
        return False
    classified = classify_scoped_request(headers, payload, http_method=str(scope.get("method", "POST")))
    if classified.kind == "reject":
        # The headers and the body disagree. That is never a request to
        # reason about further: one of the two is lying about what it does,
        # and neither answer can be trusted over the other.
        message = "MCP routing headers disagree with the body."
        await protocol_error(send, 400, classified.code or -32020, message, request_id_of(payload))
        return False
    if classified.kind == "modern":
        return True
    # Without routing headers this cannot hold the body to what the caller
    # says it is, and the per-request envelope is what pins the revision
    # the upstream will read it as.
    await legacy(send, request_id_of(payload))
    return False


def targets(method: str, params: Result) -> list[Target]:
    """The invocations a request amounts to, each priced as if it were made directly.

    A completion reads a prompt's or a resource's argument space, and a
    subscription hears about a resource's contents, so each is priced as the
    read it stands in for. A name that is not a string prices as none, which
    is refused.
    """

    if method in INVOCATION_METHODS:
        return [(method, _named(params.get("uri" if method == "resources/read" else "name")))]
    if method in READ_BY_URI:
        return [("resources/read", _named(params.get("uri")))]
    if method == "completion/complete":
        return _completion_targets(params.get("ref"))
    if method == "subscriptions/listen":
        return _subscription_targets(params.get("notifications"))
    return []


def _completion_targets(ref: Json) -> list[Target]:
    reference = ref if isinstance(ref, Mapping) else {}
    if reference.get("type") == "ref/prompt":
        return [("prompts/get", _named(reference.get("name")))]
    if reference.get("type") == "ref/resource":
        return [("resources/read", _named(reference.get("uri")))]
    return [("completion/complete", None)]


def _subscription_targets(notifications: Json) -> list[Target]:
    uris = notifications.get("resourceSubscriptions", []) if isinstance(notifications, Mapping) else []
    if not isinstance(uris, list):
        return [("subscriptions/listen", None)]
    return [("resources/read", _named(uri)) for uri in uris]


def _named(value: Json) -> str | None:
    return value if isinstance(value, str) else None
