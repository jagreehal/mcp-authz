"""Gate an MCP server you can only reach by URL.

``AuthorizedMCPServer`` needs the tools; ``gate`` needs the builder that makes
them. When all you have is an address, there is no in-process seam left to use,
and enforcement has to happen at the edge.

Nothing downstream re-checks anything here. The upstream is reached with one
service credential that outranks every caller, so a request this cannot classify
is refused rather than forwarded, a capability nobody priced fails closed rather
than inheriting that credential, and a catalogue this cannot read is withheld
rather than served whole.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import logging
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, cast

import httpx2
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.shared.exceptions import MCPError

from ._asgi import Receive, Scope, Send, denied, header, json_response, lifespan, path_of, read_body, text_response
from ._proxy_prices import prices_of
from ._proxy_record import LISTING_FIELDS, ContractRecord, listed_label
from ._proxy_route import classify, targets
from ._proxy_state import Resumed, StateSeal, asks_again, retried_state, unsealed
from ._proxy_tasks import (
    TASK_METHODS,
    MemoryTaskStore,
    TaskOwner,
    TaskStore,
    out_of_reach,
    owns,
    started_task,
    tasks_named,
)
from ._proxy_wire import (
    DROPPED_ON_FORWARD,
    PROTOCOL_VERSION,
    Client,
    RequestId,
    Result,
    Rewrite,
    disconnected,
    maybe_await,
    protocol_error,
    read_capped,
    request_id_from,
    response_headers,
    result_of,
    rewritten_headers,
    send_rewritten,
    stream_through,
)
from .audit import (
    AuditErrorSink,
    AuditEvent,
    AuditSink,
    AuthorizationDecisionSink,
    deliver_terminal_audit,
    emit_decision,
    new_call_id,
    now,
    principal_label,
)
from .canonical_json import Json
from .compile import CompiledPolicy
from .definitions import loads_exact
from .policy import Principal
from .server import ApprovalRequest, ApprovalSink, ask_approval, identity_from_access_token

KINDS = {"tools/call": "tool", "prompts/get": "prompt", "resources/read": "resource"}

#: The envelope of the proxy's own catalogue reads.
OWN_META: Mapping[str, Json] = {
    "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "mcp-authz-proxy", "version": "1"},
}

#: The least a tool result may be before it is withheld. Screening a result
#: means holding it whole, and a tool's answer is routinely larger than a
#: request this would accept.
SCREENED_RESULT_BYTES = 16 * 1024 * 1024

logger = logging.getLogger("mcp_authz.proxy")

#: The upstream credential. A callable that takes an argument receives the
#: person the call is forwarded for, so the policy can pick a narrower key per
#: role, and ``None`` for the proxy's own catalogue reads.
Bearer = str | Callable[[], str | Awaitable[str]] | Callable[[Principal | None], str | Awaitable[str]]


@dataclass(frozen=True, slots=True)
class _Authorized:
    """What a request was allowed to reach, and what its answer is held to."""

    labels: Sequence[str]
    #: The tool whose recorded definition screens the answer: the one called, or the one that started a task.
    tool: str | None = None
    #: What a retry's sealed ``requestState`` carried over from the round before.
    resumed: Resumed | None = None


@dataclass(frozen=True, slots=True)
class _Invocation:
    """What a request invokes, as a person is asked about it and the audit log records it."""

    method: str
    labels: Sequence[str]
    arguments: Json = None
    input_responses: Json = None


def _invocation(method: str, params: Mapping[str, Json], labels: Sequence[str]) -> _Invocation:
    """The call a request makes, or for ``tasks/update`` the call it continues.

    Answers for a running task are input to the tool that started it. Any
    arguments the client names beside them are not the task's, so none are read.
    """

    answers = params.get("inputResponses")
    if method == "tasks/update":
        return _Invocation("tools/call", labels, input_responses=answers)
    return _Invocation(method, labels, params.get("arguments"), answers)


class _EventOf(Protocol):
    """Builds one audit event of a call: the attempt, or what became of it."""

    def __call__(
        self,
        phase: str,
        started: float | None = None,
        error: str | None = None,
        decision: str = "allow",
        approved_by: str | None = None,
    ) -> AuditEvent: ...


class McpProxy:
    """An OAuth 2.1 resource server in front of an MCP server reached by URL."""

    def __init__(
        self,
        *,
        resource_server_url: str,
        upstream_url: str,
        upstream_bearer: Bearer,
        compiled: CompiledPolicy,
        server: str,
        token_verifier: TokenVerifier,
        authorization_servers: Sequence[str] = (),
        required_scopes: Sequence[str] = ("mcp",),
        supported_scopes: Sequence[str] = (),
        on_decision: AuthorizationDecisionSink | None = None,
        on_audit: AuditSink | None = None,
        on_audit_error: AuditErrorSink | None = None,
        on_approval: ApprovalSink | None = None,
        approval_timeout: float = 45.0,
        emitter: str | None = None,
        health_path: str = "/health",
        max_request_bytes: int = 1_048_576,
        http_client: httpx2.AsyncClient | None = None,
        upstream_timeout: float | None = None,
        tasks: TaskStore | None = None,
        request_state_key: str | None = None,
    ) -> None:
        self.resource_server_url = resource_server_url.rstrip("/")
        self.upstream_url = upstream_url
        self.upstream_bearer = upstream_bearer
        self._prices = prices_of(compiled, server)
        self.policy = compiled.policy
        self.permissions = self._prices.permissions
        self._record = ContractRecord(compiled.contracts[server])
        self._bundle = compiled.provenance.bundle_digest
        self.token_verifier = token_verifier
        self.authorization_servers = list(authorization_servers)
        self.required_scopes = list(required_scopes)
        self.supported_scopes = sorted({*required_scopes, *supported_scopes})
        self.on_decision = on_decision
        #: An ``attempt`` before each forwarded tool call, prompt get or resource
        #: read, then ``success`` or ``failure`` under the same ``call_id``. When
        #: the ``attempt`` write raises, the call does not run and the caller
        #: gets a 503.
        self.on_audit = on_audit
        self.on_audit_error = on_audit_error
        #: Asked about each call whose price needs a person, inside the request:
        #: a yes applies only to the call it was asked about.
        self.on_approval = on_approval
        self.approval_timeout = approval_timeout
        #: The most one forwarded request may take, answer included, in seconds.
        #: Past it the proxy stops the request and answers 504. ``None`` lets a
        #: request run as long as the client stays connected.
        self.upstream_timeout = upstream_timeout
        self.emitter = emitter
        self.health_path = health_path
        self.max_request_bytes = max_request_bytes
        self._http_client = http_client
        self._server = server
        #: Who started each task, so a later request about it reaches it only for
        #: them. Defaults to this process's memory: give every instance the same store.
        self._tasks: TaskStore = tasks or MemoryTaskStore()
        #: Signs the ``requestState`` handed a client when a call needs more input.
        #: Defaults to a key made at start-up: give every instance the same key.
        self._seal = StateSeal(request_state_key, f"{self.resource_server_url} {server}")

        # Asking nobody is not approving, so a server that prices an approval and
        # has no one to ask does not start.
        if self._prices.approvals and on_approval is None:
            raise ValueError(
                f"MCP approval is not configured: on '{server}', {', '.join(self._prices.approvals)} "
                "require approval, and no on_approval was given."
            )

        self._base_path = path_of(self.resource_server_url)
        self._metadata_path = "/.well-known/oauth-protected-resource" + self._base_path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await lifespan(receive, send)
            return
        if scope["type"] != "http":
            return

        path = str(scope.get("path", "/"))
        if path == self._metadata_path:
            await json_response(
                send,
                200,
                {
                    "resource": self.resource_server_url,
                    "authorization_servers": self.authorization_servers,
                    "scopes_supported": self.supported_scopes,
                    "bearer_methods_supported": ["header"],
                },
            )
            return
        if path == self.health_path:
            # Counts, not names, and never the upstream's address. This answers
            # the operator's question — did my policy load, and does it match the
            # capabilities — without handing an unauthenticated scanner a map of
            # what sits behind.
            await json_response(
                send,
                200,
                {
                    "ok": True,
                    "mode": "proxy",
                    "resource": self.resource_server_url,
                    "authorization": {"mode": "policy", "roles": len(self.policy.roles)},
                    "capabilities": len(self.permissions),
                },
            )
            return
        if path != (self._base_path or "/"):
            await text_response(
                send,
                404,
                f"No MCP endpoint at {path}. This proxy answers on {self._base_path or '/'}, "
                "which is also the audience its tokens must carry.\n",
            )
            return
        if str(scope.get("method", "POST")).upper() != "POST":
            # 2026-07-28 removed the GET stream; change notifications arrive on
            # a subscriptions/listen POST, which is priced like any other.
            await json_response(
                send,
                405,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "This endpoint accepts POST."}},
                [(b"allow", b"POST")],
            )
            return

        token = await self._token(scope)
        if token is None:
            await self._challenge(send, "invalid_token", "A valid bearer token is required.")
            return
        if not set(self.required_scopes).issubset(set(token.scopes)):
            missing = " ".join(sorted(set(self.required_scopes) - set(token.scopes)))
            await self._challenge(send, "insufficient_scope", f"The token is missing {missing}", status=403)
            return

        try:
            principal = self.policy(identity_from_access_token(token))
        except MCPError as error:
            await self._challenge(send, "invalid_token", error.message)
            return
        if not principal.permissions:
            await emit_decision(self.on_decision, principal, "deny", "not_permitted", self.emitter)
            await denied(
                send,
                f"{principal_label(principal)} matches no rule in the access policy, so they hold no "
                "permissions. Ask an administrator to grant them a role.",
            )
            return

        body = await read_body(receive, self.max_request_bytes)
        if body is None:
            await protocol_error(send, 413, -32000, f"Request body exceeds the {self.max_request_bytes} byte limit.")
            return

        route = await classify(scope, send, body)
        if route is None:
            return
        method, params = route

        authorized = await self._authorize(send, principal, method, params, request_id_from(body))
        if authorized is None:
            return
        await emit_decision(self.on_decision, principal, "allow", None, self.emitter)
        if authorized.resumed is not None:
            body = unsealed(loads_exact(body), authorized.resumed)
        await self._forward_recorded(scope, receive, send, body, principal, method, params, authorized)

    async def _authorize(
        self, send: Send, principal: Principal, method: str, params: Result, request_id: RequestId
    ) -> _Authorized | None:
        """What the request may reach, or ``None`` once a refusal was sent."""

        owners = await self._owned_tasks(send, principal, method, params, request_id)
        if owners is None:
            return None
        if method in TASK_METHODS:
            # A finished task's result is screened against the tool that started it, and input reaches that tool.
            started_by = self._tool_label(owners[0].tool)
            if method == "tasks/update":
                return _Authorized((started_by,))
            return _Authorized((), started_by if method == "tasks/get" else None)
        labels = await self._permitted(send, principal, method, params)
        if labels is None or not await self._verify(send, principal, labels):
            return None
        tool = labels[0] if method == "tools/call" else None
        if tool is not None and not await self._arguments_match(send, tool, params, request_id):
            return None
        return await self._resume(send, principal, (method, params), _Authorized(labels, tool), request_id)

    async def _resume(
        self,
        send: Send,
        principal: Principal,
        call: tuple[str, Result],
        authorized: _Authorized,
        request_id: RequestId,
    ) -> _Authorized | None:
        """Open the sealed ``requestState`` a retry carries, or ``None`` once a refusal was sent."""

        method, params = call
        sealed = retried_state(method, params)
        if sealed is None:
            return authorized
        opened = self._seal.open(sealed, principal, params)
        if isinstance(opened, str):
            await protocol_error(send, 400, -32602, f"Invalid params: {opened}.", request_id)
            return None
        return _Authorized(authorized.labels, authorized.tool, opened)

    async def _owned_tasks(
        self, send: Send, principal: Principal, method: str, params: Result, request_id: RequestId
    ) -> list[TaskOwner] | None:
        """The owner of each task a request names, or ``None`` once a refusal was sent.

        Someone else's task reads as no task at all: its id says nothing about
        whether it exists. One whose tool the caller may no longer call is refused.
        """

        task_id = params.get("taskId")
        task_ids = tasks_named(method, task_id if isinstance(task_id, str) else None, params)
        if task_ids is None:
            await self._refuse(send, principal, f"a {method} that names no task, or names one other than by its id")
            return None
        owners: list[TaskOwner] = []
        for named in task_ids:
            owner = await self._tasks.get(named)
            if owner is None or not owns(owner, principal, self._server):
                await protocol_error(send, 400, -32602, f"Invalid params: no task '{named}'.", request_id)
                return None
            because = out_of_reach(owner, named, self.permissions.get(self._tool_label(owner.tool)), principal)
            if because is not None:
                await self._refuse(send, principal, because)
                return None
            owners.append(owner)
        return owners

    async def _forward_recorded(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        body: bytes,
        principal: Principal,
        method: str,
        params: Mapping[str, Any],
        authorized: _Authorized,
    ) -> None:
        """Forward within the deadline, stop when the client leaves, and record the call."""

        request_id = request_id_from(body)
        invocation = _invocation(method, params, authorized.labels)
        event = self._audited_call(principal, invocation, params)
        if not await self._attempted(send, event, request_id):
            return
        approved, approved_by = await self._approve(send, principal, invocation, event, request_id)
        if not approved:
            return
        rewrite = self._rewrite_for(method, params, principal, authorized.tool)

        status: int | None = None

        async def watched(message: Any) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        started = time.monotonic()
        try:
            forward = self._forward(scope, watched, body, principal, method, rewrite)
            outcome = await self._within_deadline(receive, forward)
        except Exception as raised:
            if event is not None:
                failure = event("failure", started, str(raised), approved_by=approved_by)
                await deliver_terminal_audit(self.on_audit, self.on_audit_error, failure)
            raise

        failed: str | None = None
        if outcome == "timeout":
            failed = f"The upstream did not answer within {self.upstream_timeout}s."
            if status is None:
                await protocol_error(send, 504, -32000, failed, request_id)
            else:
                await send({"type": "http.response.body", "body": b""})
        elif outcome == "disconnected":
            failed = "The client closed the request."
        elif status is None or status >= 400:
            failed = f"HTTP {status}"
        if event is not None:
            await deliver_terminal_audit(
                self.on_audit,
                self.on_audit_error,
                event("failure" if failed else "success", started, failed, approved_by=approved_by),
            )

    async def _attempted(self, send: Send, event: _EventOf | None, request_id: RequestId) -> bool:
        """Record the attempt; an action nobody could record does not happen."""

        if event is None or self.on_audit is None:
            return True
        try:
            await maybe_await(self.on_audit(event("attempt")))
        except Exception:  # noqa: BLE001 - the refusal is the answer, whatever the sink raised
            await protocol_error(
                send, 503, -32000, "The audit log refused the write, so the call did not run.", request_id
            )
            return False
        return True

    async def _approve(
        self,
        send: Send,
        principal: Principal,
        invocation: _Invocation,
        event: _EventOf | None,
        request_id: RequestId,
    ) -> tuple[bool, str | None]:
        """Ask a person when the call's price says one must agree, and who said yes. A no ends the call here."""

        arguments = invocation.arguments
        label = self._prices.approval_needed(invocation.method, invocation.labels, arguments)
        if label is None:
            return True, None
        name = _name_of(label)
        request = ApprovalRequest(
            issuer=principal.issuer,
            sub=principal.sub,
            email=principal.email,
            kind=KINDS[invocation.method],
            name=name,
            permission=self.permissions[label],
            arguments=arguments if isinstance(arguments, Mapping) else {},
            at=now(),
            input_responses=invocation.input_responses,
        )
        # SAFETY: __init__ refuses to start when a price asks for a person and on_approval is None.
        answer = await ask_approval(cast(ApprovalSink, self.on_approval), request, self.approval_timeout)
        decision = answer.decision
        if answer.refusal is None:
            return True, decision.by
        refused = f"{name} was not approved: {decision.reason or 'refused'}"
        if event is not None:
            outcome = event("refused", None, refused, decision="deny", approved_by=decision.by)
            await deliver_terminal_audit(self.on_audit, self.on_audit_error, outcome)
        await protocol_error(send, 403, -32003, refused, request_id, answer.refusal)
        return False, None

    async def _within_deadline(self, receive: Receive, forward: Awaitable[None]) -> str:
        """``done``, ``timeout`` or ``disconnected``, stopping the forward on either of the last two."""

        forwarding = asyncio.ensure_future(forward)
        hangup = asyncio.ensure_future(disconnected(receive))
        try:
            done, _ = await asyncio.wait(
                {forwarding, hangup}, timeout=self.upstream_timeout, return_when=asyncio.FIRST_COMPLETED
            )
        finally:
            for task in (forwarding, hangup):
                task.cancel()
            await asyncio.gather(forwarding, hangup, return_exceptions=True)
        if forwarding in done:
            forwarding.result()
            return "done"
        return "disconnected" if hangup in done else "timeout"

    def _audited_call(
        self, principal: Principal, invocation: _Invocation, params: Mapping[str, Any]
    ) -> _EventOf | None:
        """How to record this call, or ``None`` when nothing listens or the method invokes nothing.

        A resource read names the first registration covering its URI, and
        carries the URI itself as ``resource``.
        """

        method = invocation.method
        if self.on_audit is None or method not in KINDS or not invocation.labels:
            return None
        label = invocation.labels[0]
        named = params.get("uri" if method == "resources/read" else "name")
        call_id = new_call_id()

        def event(
            phase: str,
            started: float | None = None,
            error: str | None = None,
            decision: str = "allow",
            approved_by: str | None = None,
        ) -> AuditEvent:
            return AuditEvent(
                call_id=call_id,
                issuer=principal.issuer,
                sub=principal.sub,
                email=principal.email,
                domain=principal.domain,
                client=principal.client,
                actor=principal.actor,
                emitter=self.emitter,
                kind=KINDS[method],
                name=_name_of(label),
                permission=self.permissions[label],
                resource=named if method == "resources/read" and isinstance(named, str) else None,
                decision=decision,
                approved_by=approved_by,
                bundle=self._bundle,
                phase=phase,
                at=now(),
                duration_ms=None if started is None else (time.monotonic() - started) * 1000,
                error=error,
            )

        return event

    async def _arguments_match(
        self, send: Send, tool: str, params: Mapping[str, Any], request_id: str | int | None
    ) -> bool:
        """Refuse arguments the approved definition does not describe.

        An upstream sees whatever a caller sends. Holding the arguments to the
        recorded schema keeps a call inside what was approved, even where the
        upstream itself would accept more.
        """

        error = self._record.arguments_error(tool, params.get("arguments"))
        if error is None:
            return True
        await protocol_error(
            send,
            400,
            -32602,
            f"Invalid params: the arguments do not match the inputSchema recorded for '{tool}': {error}",
            request_id,
        )
        return False

    async def _price(
        self, send: Send, principal: Principal, targets: Sequence[tuple[str, str | None]]
    ) -> list[str] | None:
        """The labels an invocation reaches, or ``None`` once a refusal was sent.

        Refuses one nobody priced, so a new upstream tool inherits nothing.
        """

        labels: list[str] = []
        for method, name in targets:
            if not name:
                await self._refuse(send, principal, f"a {method} that names no capability")
                return None
            off = self._prices.closed_over(method, name)
            if off is not None:
                await self._refuse(
                    send, principal, f"the resource '{off}', which also covers this URI and is turned off"
                )
                return None
            entries = self._entries_for(method, name)
            if not entries:
                await self._refuse(
                    send, principal, f"the capability '{name}', which is not priced in the permission map"
                )
                return None
            # Patterns can overlap, and which registration an upstream routes a
            # URI to is its business, not something to guess from the order of a
            # permission map. So every pattern that covers it has to be satisfied.
            failed = next((permission for _, permission in entries if not principal.can(permission)), None)
            if failed is not None:
                await self._refuse(send, principal, f"the permission '{failed}'")
                return None
            labels.extend(label for label, _ in entries)
        return labels

    async def _permitted(self, send: Send, principal: Principal, method: str, params: Result) -> list[str] | None:
        """The labels a call reaches, by what it names and then by its own arguments; ``None`` once refused.

        Arguments that need a permission the caller lacks end the call here,
        before the upstream is asked anything.
        """

        labels = await self._price(send, principal, targets(method, params))
        if labels is None:
            return None
        lacked = self._prices.lacked(method, labels, params.get("arguments"), principal.can)
        if lacked is None:
            return labels
        await self._refuse(send, principal, f"the permission '{lacked}'")
        return None

    async def _refuse(self, send: Send, principal: Principal, because: str) -> None:
        await emit_decision(self.on_decision, principal, "deny", "policy_denied", self.emitter)
        await denied(
            send,
            f"{principal_label(principal)} matches no rule in the access policy granting {because}. "
            "Ask an administrator to grant them a role.",
        )

    def _entries_for(self, method: str, name: str) -> list[tuple[str, str]]:
        """Each priced label an invocation reaches, with its permission."""

        if method == "resources/read":
            return self._prices.covering(name)
        label = self._tool_label(name) if method == "tools/call" else f"prompt:{name}"
        permission = self.permissions.get(label)
        return [(label, permission)] if permission else []

    def _tool_label(self, name: str) -> str:
        return f"tool:{name}" if name not in self.permissions and f"tool:{name}" in self.permissions else name

    def _label(self, field: str, name: str) -> str:
        if field == "tools":
            return self._tool_label(name)
        return f"prompt:{name}" if field == "prompts" else f"resource:{name}"

    async def _verify(self, send: Send, principal: Principal, labels: Sequence[str]) -> bool:
        """Refuse an invocation whose definition is not the one approved.

        A client may call without listing first, so a label this has not seen
        lately is checked against the upstream's own catalogue before the call
        goes anywhere.
        """

        if not all(self._record.verified(label) for label in labels):
            async with self._client() as client:
                await self._record.refresh(functools.partial(self._ask_upstream, client), self._label)
        for label in labels:
            if self._record.verified(label):
                continue
            because = "changed since it was recorded" if self._record.seen(label) else "is not offered by the upstream"
            await emit_decision(self.on_decision, principal, "deny", "policy_denied", self.emitter)
            await denied(
                send,
                f"'{label}' {because}, so it is not the capability that was approved. "
                "Review the change and re-record its definition to approve it.",
            )
            return False
        return True

    async def _ask_upstream(
        self, client: httpx2.AsyncClient, method: str, params: Mapping[str, Any]
    ) -> Mapping[str, Any] | None:
        """One request of the proxy's own, or ``None`` when no usable result came back."""

        headers = {
            "authorization": f"Bearer {await self._bearer(None)}",
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": PROTOCOL_VERSION,
            "mcp-method": method,
        }
        request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"_meta": OWN_META, **params}}
        body = json.dumps(request).encode()
        try:
            raw, response = await asyncio.wait_for(self._read_own(client, headers, body), self.upstream_timeout)
        except (httpx2.HTTPError, asyncio.TimeoutError):
            logger.warning("mcp-authz proxy: could not read %s from the upstream", method, exc_info=True)
            return None
        if raw is None or not response.is_success:
            return None
        return result_of(raw, response.headers.get("content-type", ""))

    async def _read_own(
        self, client: httpx2.AsyncClient, headers: Mapping[str, str], body: bytes
    ) -> tuple[bytes | None, httpx2.Response]:
        response = await client.send(
            client.build_request("POST", self.upstream_url, headers=headers, content=body), stream=True
        )
        try:
            return await read_capped(response, self.max_request_bytes), response
        finally:
            await response.aclose()

    async def _bearer(self, principal: Principal | None) -> str:
        source = self.upstream_bearer
        if isinstance(source, str):
            return source
        if _takes_an_argument(source):
            bearer = cast(Callable[[Principal | None], str | Awaitable[str]], source)(principal)
        else:
            bearer = cast(Callable[[], str | Awaitable[str]], source)()
        return bearer if isinstance(bearer, str) else await bearer

    def _client(self) -> Client:
        return Client(self._http_client)

    async def _forward(
        self, scope: Scope, send: Send, body: bytes, principal: Principal, method: str, rewrite: Rewrite | None
    ) -> None:
        """Swap the caller's credential for the service one, forward, then filter."""

        bearer = await self._bearer(principal)

        dropped = set(DROPPED_ON_FORWARD)
        # RFC 9110 section 7.6.1: `Connection` names further fields that belong
        # to this hop only. They are named at run time, so a fixed list cannot
        # know them, and forwarding one sends the previous hop's private state to
        # the next.
        connection = header(scope.get("headers", ()), b"connection") or ""
        dropped.update(field.strip().lower() for field in connection.split(",") if field.strip())
        headers = {
            key.decode("latin-1"): value.decode("latin-1")
            for key, value in scope.get("headers", ())
            if key.decode("latin-1").lower() not in dropped
        }
        headers["authorization"] = f"Bearer {bearer}"

        async with self._client() as client:
            request = client.build_request("POST", self.upstream_url, headers=headers, content=body)
            response = await client.send(request, stream=True)
            try:
                await self._answer(send, response, method, rewrite, request_id_from(body))
            finally:
                await response.aclose()

    async def _answer(
        self,
        send: Send,
        response: httpx2.Response,
        method: str,
        rewrite: Rewrite | None,
        request_id: str | int | None,
    ) -> None:
        if rewrite is None:
            await stream_through(send, response)
            return
        # A listing is one caller's view; an answer is what any caller with the
        # same request would get, and keeps the upstream's caching. An answer is
        # held whole to be screened, and answers run larger than catalogues.
        catalogue = method in LISTING_FIELDS or method == "server/discover"
        headers = rewritten_headers(response) if catalogue else response_headers(response)
        limit = self.max_request_bytes if catalogue else max(self.max_request_bytes, SCREENED_RESULT_BYTES)
        await send_rewritten(send, response, rewrite, limit, method, request_id, headers)

    def _rewrite_for(self, method: str, params: Result, principal: Principal, tool: str | None) -> Rewrite | None:
        """How the upstream's answer is rewritten for this caller, or ``None`` when it streams through unread."""

        field = LISTING_FIELDS.get(method)
        if field is not None:
            return self._listing_rewrite(field, principal)
        if method == "server/discover":
            return self._record.hold_instructions
        if method == "tools/call" and tool is not None:
            return self._call_rewrite(tool, params, principal)
        if method == "tasks/get" and tool is not None:
            return self._record.checked_task(tool)
        uri = params.get("uri")
        # A skill's files are text the model reads, so each is held to the digest recorded for it.
        skill = self._prices.skill_of(uri) if method == "resources/read" and isinstance(uri, str) else None
        return self._record.checked_skill_file(skill) if skill is not None else None

    def _call_rewrite(self, tool: str, params: Result, principal: Principal) -> Rewrite:
        """A tool's answer screened; a task it starts noted as this caller's; a state it asks back with sealed."""

        screen = self._record.checked_output(tool)
        requires = self._prices.required("tools/call", [tool], params.get("arguments"))
        owner = TaskOwner(self._server, principal.issuer, principal.sub, _name_of(tool), requires)

        async def rewrite(result: Result) -> Result:
            started = started_task(result)
            if started is not None:
                await self._tasks.set(started[0], owner, started[1])
            screened = screen(result)
            asks = asks_again(result)
            if asks is None:
                return screened
            sealed = self._seal.seal(asks, principal, params)
            return {**screened, "requestState": sealed}

        return rewrite

    def _listing_rewrite(self, field: str, principal: Principal) -> Callable[[Mapping[str, Any]], Mapping[str, Any]]:
        def rewrite(result: Mapping[str, Any]) -> dict[str, Any]:
            # What one caller may see is not what the next may, so no cache
            # shared across tokens may hold it, whatever the upstream said.
            items = result.get(field)
            if not isinstance(items, list):
                return {**result, "cacheScope": "private"}
            # A changed definition is dropped before permissions are consulted:
            # being allowed the old one is not consent to the new one.
            visible = [item for item in items if self._shown(field, item, principal)]
            return {**result, field: visible, "cacheScope": "private"}

        return rewrite

    def _shown(self, field: str, item: Json, principal: Principal) -> bool:
        label = listed_label(field, item, self._label)
        if label is None or not isinstance(item, Mapping):
            return False
        return self._record.matches(label, item) and _visible(self.permissions.get(label), principal)

    async def _token(self, scope: Scope) -> AccessToken | None:
        authorization = header(scope.get("headers", ()), b"authorization")
        if authorization is None or not authorization.lower().startswith("bearer "):
            return None
        return await self.token_verifier.verify_token(authorization[7:].strip())

    async def _challenge(self, send: Send, code: str, description: str, status: int = 401) -> None:
        challenge = (
            f'Bearer error="{code}", error_description="{description}", '
            f'resource_metadata="{self.resource_server_url}{self._metadata_path}"'
        )
        await json_response(
            send,
            status,
            {"error": code, "error_description": description},
            [(b"www-authenticate", challenge.encode())],
        )


def _takes_an_argument(function: Callable[..., object]) -> bool:
    try:
        return bool(inspect.signature(function).parameters)
    except (TypeError, ValueError):
        return False


def _visible(permission: str | None, principal: Principal) -> bool:
    return permission is not None and principal.can(permission)


def _name_of(label: str) -> str:
    return label.split(":", 1)[1] if ":" in label else label
