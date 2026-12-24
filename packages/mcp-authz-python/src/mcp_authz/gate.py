"""Gate a server somebody else builds.

``AuthorizedMCPServer`` is for tools you write. This is for the ones you
already have: an MCP server from another package, or one you are not ready
to change, whose tools were never declared with a permission.

It cannot read a built server's tool list, so this wraps the server *before*
registration and gates each call as it happens. That needs one hook from
whoever builds it::

    server = options.wrap(MCPServer(...)) if options.wrap else MCPServer(...)
    build_server(config, wrap=lambda s: gate(s, principal, PERMISSIONS))
"""

from __future__ import annotations

import functools
import inspect
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any, TypeVar, cast

from mcp import UriTemplate
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.prompts.base import Prompt
from mcp.server.mcpserver.utilities.context_injection import find_context_parameter

from .audit import (
    AuditErrorSink,
    AuditEvent,
    AuditSink,
    deliver_terminal_audit,
    new_call_id,
    now,
)
from .canonical_json import Json
from .policy import Principal
from .server import (
    ApprovalPredicate,
    ApprovalSink,
    ending_of,
    input_responses_of,
    request_approval,
    without_context,
)

_CallableT = TypeVar("_CallableT", bound=Callable[..., Any])

#: The parameter a gated tool that takes no Context of its own gets one through, for the answers a retry brings.
_HIDDEN_CONTEXT = "mcp_authz_context"


def _answers(hidden: Context[Any, Any] | None, arguments: Iterable[object]) -> Json:
    """What the client answered this round, from the request the SDK is serving."""

    context = hidden or next((value for value in arguments if isinstance(value, Context)), None)
    if context is None:
        return None
    try:
        params = context.request_context.params
    except ValueError:  # called directly, outside a request
        return None
    return input_responses_of(params)


def _resource_handler(guarded: _CallableT, function: Callable[..., Any], uri: str) -> _CallableT:
    """A template's handler is passed the request's Context; a static resource cannot take one, nor be retried."""

    return _with_context(guarded, function) if UriTemplate.parse(uri).variable_names else guarded


def _prompt_with_context(prompt: Prompt, fn: Callable[..., Any]) -> Prompt:
    """The prompt run by ``fn``, passed the request's Context under the prompt's own name for it, or the hidden one."""

    return prompt.model_copy(update={"fn": fn, "context_kwarg": prompt.context_kwarg or _HIDDEN_CONTEXT})


def _with_context(guarded: _CallableT, function: Callable[..., Any]) -> _CallableT:
    """``guarded``, passed the request's Context by the SDK even when the tool takes none, unseen in its schema."""

    if find_context_parameter(function) is not None:
        return guarded
    try:
        signature = inspect.signature(function, eval_str=True)
    except NameError:  # an annotation that does not resolve: the SDK cannot read it either
        return guarded
    parameters = list(signature.parameters.values())
    at = next((i for i, p in enumerate(parameters) if p.kind is inspect.Parameter.VAR_KEYWORD), len(parameters))
    parameters.insert(
        at, inspect.Parameter(_HIDDEN_CONTEXT, inspect.Parameter.KEYWORD_ONLY, default=None, annotation=Context)
    )
    object.__setattr__(guarded, "__signature__", signature.replace(parameters=parameters))
    object.__setattr__(guarded, "__annotations__", {**inspect.get_annotations(function), _HIDDEN_CONTEXT: Context})
    return guarded


def gate(
    server: MCPServer,
    principal: Principal,
    permissions: Mapping[str, str],
    *,
    approval: Mapping[str, ApprovalPredicate] | None = None,
    on_approval: ApprovalSink | None = None,
    approval_timeout: float = 45.0,
    on_audit: AuditSink | None = None,
    on_audit_error: AuditErrorSink | None = None,
    emitter: str | None = None,
) -> MCPServer:
    """Wrap registration so only priced, permitted capabilities stay visible."""

    required = dict(permissions)
    approval_map = dict(approval) if approval is not None else {}

    original_add_tool = server.add_tool
    original_add_prompt = server.add_prompt
    original_add_resource = server.add_resource
    original_resource = server.resource

    def _permission(label: str, kind: str, name: str) -> str:
        permission = required.get(label)
        if permission is None:
            raise ValueError(
                f"gate(): no permission declared for {kind} '{name}'. "
                f"Add '{label}' to the permission map, or stop registering it."
            )
        return permission

    def _approval_for(label: str, kind: str, name: str) -> ApprovalPredicate | None:
        needed = approval_map.get(label)
        if not needed:
            return None
        if on_approval is None:
            raise ValueError(f"gate(): {kind} '{name}' asks for approval, but no 'on_approval' was passed.")
        return needed

    def _guard(
        function: Callable[..., Any],
        *,
        kind: str,
        name: str,
        permission: str,
        needed: ApprovalPredicate | None,
    ) -> Callable[..., Any]:
        signature = inspect.signature(function)

        def event(
            phase: str,
            call_id: str,
            started: float | None = None,
            *,
            decision: str = "allow",
            approved_by: str | None = None,
            error: str | None = None,
        ) -> AuditEvent:
            return AuditEvent(
                call_id=call_id,
                issuer=principal.issuer,
                sub=principal.sub,
                email=principal.email,
                domain=principal.domain,
                client=principal.client,
                actor=principal.actor,
                emitter=emitter,
                kind=kind,
                name=name,
                permission=permission,
                decision=decision,
                phase=phase,
                at=now(),
                approved_by=approved_by,
                duration_ms=None if started is None else (time.perf_counter() - started) * 1000,
                error=error,
            )

        @functools.wraps(function)
        async def guarded(*args: Any, **kwargs: Any) -> Any:
            hidden = kwargs.pop(_HIDDEN_CONTEXT, None)
            call_id = new_call_id()
            bound = signature.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            arguments = without_context(bound.arguments)
            ask = needed(arguments) if callable(needed) else bool(needed)
            if on_audit is not None:
                # Awaited, and a rejection stops the call: their calls landing in
                # your log is the only record tying a person to an action when the
                # server was written by somebody else.
                await _call_audit(on_audit, event("attempt", call_id))
            started = time.perf_counter()
            approver: str | None = None
            try:
                if ask:
                    approver = await request_approval(
                        on_approval=on_approval,
                        approval_timeout=approval_timeout,
                        kind=kind,
                        name=name,
                        permission=permission,
                        arguments=arguments,
                        principal=principal,
                        input_responses=_answers(hidden, bound.arguments.values()),
                    )
                result = function(*args, **kwargs)
                value = await result if inspect.isawaitable(result) else result
            except Exception as error:
                end = ending_of(error, approver)
                ended = event(
                    end.phase,
                    call_id,
                    started,
                    decision=end.decision,
                    approved_by=end.approved_by,
                    error=end.error,
                )
                await deliver_terminal_audit(on_audit, on_audit_error, ended)
                raise
            await deliver_terminal_audit(
                on_audit, on_audit_error, event("success", call_id, started, approved_by=approver)
            )
            return value

        return guarded

    def add_tool(fn: Callable[..., Any], name: str | None = None, **options: Any) -> None:
        tool_name = name or getattr(fn, "__name__", None) or "tool"
        permission = _permission(tool_name, "tool", tool_name)
        needed = _approval_for(tool_name, "tool", tool_name)
        wrapped = (
            _with_context(_guard(fn, kind="tool", name=tool_name, permission=permission, needed=needed), fn)
            if needed is not None or on_audit is not None
            else fn
        )
        original_add_tool(wrapped, name=name, **options)
        if not principal.can(permission):
            server.remove_tool(tool_name)

    def add_prompt(prompt: Any) -> None:
        prompt_name = str(prompt.name)
        label = f"prompt:{prompt_name}"
        permission = _permission(label, "prompt", prompt_name)
        needed = _approval_for(label, "prompt", prompt_name)
        to_add = prompt
        if (needed is not None or on_audit is not None) and getattr(prompt, "fn", None) is not None:
            wrapped_fn = _guard(prompt.fn, kind="prompt", name=prompt_name, permission=permission, needed=needed)
            to_add = _prompt_with_context(prompt, wrapped_fn)
        original_add_prompt(to_add)
        if not principal.can(permission):
            server.remove_prompt(prompt_name)

    def add_resource(resource: Any) -> None:
        uri = str(resource.uri)
        label = f"resource:{uri}"
        permission = _permission(label, "resource", uri)
        if not principal.can(permission):
            return
        needed = _approval_for(label, "resource", uri)
        to_add = resource
        if (needed is not None or on_audit is not None) and getattr(resource, "fn", None) is not None:
            wrapped_fn = _guard(resource.fn, kind="resource", name=uri, permission=permission, needed=needed)
            to_add = resource.model_copy(update={"fn": wrapped_fn})
        original_add_resource(to_add)

    def resource(uri: str, **options: Any) -> Callable[[_CallableT], _CallableT]:
        """Price the URI before the SDK registers (templates bypass ``add_resource``)."""

        label = f"resource:{uri}"
        permission = _permission(label, "resource", uri)
        if not principal.can(permission):

            def skip(function: _CallableT) -> _CallableT:
                return function

            return skip

        needed = _approval_for(label, "resource", uri)

        def decorate(function: _CallableT) -> _CallableT:
            to_register = (
                _resource_handler(
                    _guard(function, kind="resource", name=uri, permission=permission, needed=needed), function, uri
                )
                if needed is not None or on_audit is not None
                else function
            )
            # Static resources call self.add_resource; use the original so we
            # do not price or wrap the handler a second time.
            object.__setattr__(server, "add_resource", original_add_resource)
            try:
                return cast(_CallableT, original_resource(uri, **options)(to_register))
            finally:
                object.__setattr__(server, "add_resource", add_resource)

        return decorate

    # The tool and prompt decorators register through self.add_*, so patching
    # add_tool and add_prompt catches them too. Only `resource` needs its own.
    object.__setattr__(server, "add_tool", add_tool)
    object.__setattr__(server, "add_prompt", add_prompt)
    object.__setattr__(server, "add_resource", add_resource)
    object.__setattr__(server, "resource", resource)
    return server


async def _call_audit(sink: AuditSink, event: AuditEvent) -> None:
    result = sink(event)
    if inspect.isawaitable(result):
        await result
