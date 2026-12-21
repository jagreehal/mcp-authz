"""Public seams for gate(): wrap somebody else's MCPServer before registration."""

from __future__ import annotations

import contextlib

import pytest
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.shared.exceptions import MCPError

from mcp_authz import ApprovalDecision, ApprovalRequest, AuditEvent, Principal, gate


def _reader() -> Principal:
    return Principal(
        issuer="https://auth.example.com",
        sub="dana",
        email="dana@acme.com",
        domain="acme.com",
        roles=("reader",),
        permissions=("testrail:read",),
    )


PERMISSIONS = {"get_case": "testrail:read", "delete_run": "testrail:delete"}


def _lead() -> Principal:
    return Principal(
        issuer="https://auth.example.com",
        sub="lead",
        email="lead@acme.com",
        domain="acme.com",
        roles=("lead",),
        permissions=("testrail:read", "testrail:delete"),
    )


def _their_builder(server: MCPServer) -> MCPServer:
    server.add_tool(lambda: {"ok": True}, name="get_case")
    server.add_tool(lambda: {"ok": True}, name="delete_run")
    return server


async def test_undeclared_tool_registration_raises() -> None:
    server = gate(MCPServer("theirs"), _reader(), {})

    with pytest.raises(ValueError, match=r"gate\(\): no permission declared for tool 'surprise'"):
        server.add_tool(lambda: "ok", name="surprise")

    assert [tool.name for tool in await server.list_tools()] == []


async def test_unpermitted_tools_are_hidden_from_list() -> None:
    server = _their_builder(gate(MCPServer("theirs"), _reader(), PERMISSIONS))
    names = sorted(tool.name for tool in await server.list_tools())
    assert names == ["get_case"]


async def test_permitted_tools_are_visible_and_callable() -> None:
    server = _their_builder(gate(MCPServer("theirs"), _lead(), PERMISSIONS))
    names = sorted(tool.name for tool in await server.list_tools())
    assert names == ["delete_run", "get_case"]

    result = await server.call_tool("get_case", {})
    assert result is not None


def test_approval_without_sink_fails_at_registration() -> None:
    with pytest.raises(ValueError, match=r"gate\(\): tool 'delete_run' asks for approval"):
        gate(
            MCPServer("theirs"),
            _lead(),
            PERMISSIONS,
            approval={"delete_run": True},
        ).add_tool(lambda: "gone", name="delete_run")


@pytest.mark.parametrize(
    ("raised", "phase"),
    [
        (None, "success"),
        (RuntimeError("api down"), "failure"),
        (MCPError(-32003, "no", {"reason": "approval_refused", "by": "eve@acme.com"}), "failure"),
    ],
)
async def test_the_audit_log_names_who_approved(raised: Exception | None, phase: str) -> None:
    events: list[AuditEvent] = []

    async def approve(_: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(True, by="sam@acme.com")

    def delete_run() -> str:
        if raised is not None:
            raise raised
        return "gone"

    server = gate(
        MCPServer("theirs"),
        _lead(),
        PERMISSIONS,
        approval={"delete_run": True},
        on_approval=approve,
        on_audit=events.append,
    )
    server.add_tool(delete_run, name="delete_run")

    with contextlib.suppress(Exception):
        await server.call_tool("delete_run", {})
    assert [(event.phase, event.approved_by) for event in events] == [("attempt", None), (phase, "sam@acme.com")]


async def test_approval_refused_stops_the_handler() -> None:
    ran = False

    async def refuse(_: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(False, by="sam@acme.com", reason="not during the freeze")

    def delete_run() -> str:
        nonlocal ran
        ran = True
        return "gone"

    server = gate(
        MCPServer("theirs"),
        _lead(),
        PERMISSIONS,
        approval={"delete_run": True},
        on_approval=refuse,
    )
    server.add_tool(delete_run, name="delete_run")

    with pytest.raises(MCPError) as error:
        await server.call_tool("delete_run", {})
    assert error.value.data["reason"] == "approval_refused"
    assert error.value.data["detail"] == "not during the freeze"
    assert ran is False


PROMPT_PERMISSIONS = {"prompt:triage_case": "testrail:read", "prompt:close_run": "testrail:delete"}
RESOURCE_PERMISSIONS = {"resource:case://all": "testrail:read", "resource:case://secret": "testrail:delete"}


async def test_undeclared_prompt_registration_raises() -> None:
    server = gate(MCPServer("theirs"), _reader(), {})

    with pytest.raises(ValueError, match=r"gate\(\): no permission declared for prompt 'surprise'"):

        @server.prompt()
        def surprise() -> str:
            return "no"


async def test_unpermitted_prompts_are_hidden() -> None:
    server = gate(MCPServer("theirs"), _reader(), PROMPT_PERMISSIONS)

    @server.prompt()
    def triage_case() -> str:
        return "triage"

    @server.prompt()
    def close_run() -> str:
        return "close"

    names = sorted(prompt.name for prompt in await server.list_prompts())
    assert names == ["triage_case"]


async def test_permitted_prompt_is_callable() -> None:
    server = gate(MCPServer("theirs"), _lead(), PROMPT_PERMISSIONS)

    @server.prompt()
    def triage_case() -> str:
        return "triage"

    result = await server.get_prompt("triage_case")
    assert result is not None


async def test_undeclared_resource_registration_raises() -> None:
    server = gate(MCPServer("theirs"), _reader(), {})

    with pytest.raises(ValueError, match=r"gate\(\): no permission declared for resource 'case://x'"):

        @server.resource("case://x")
        def cases() -> str:
            return "x"


async def test_unpermitted_resources_are_not_registered() -> None:
    server = gate(MCPServer("theirs"), _reader(), RESOURCE_PERMISSIONS)

    @server.resource("case://all")
    def cases() -> str:
        return "all"

    @server.resource("case://secret")
    def secret() -> str:
        return "secret"

    uris = sorted(str(resource.uri) for resource in await server.list_resources())
    assert uris == ["case://all"]


async def test_permitted_resource_is_readable() -> None:
    server = gate(MCPServer("theirs"), _lead(), RESOURCE_PERMISSIONS)

    @server.resource("case://all")
    def cases() -> str:
        return "all cases"

    contents = list(await server.read_resource("case://all"))
    assert getattr(contents[0], "content", None) == "all cases"


async def test_approval_allows_an_async_tool() -> None:
    async def allow(_: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(True, by="sam@acme.com")

    async def delete_run() -> str:
        return "gone"

    server = gate(
        MCPServer("theirs"),
        _lead(),
        PERMISSIONS,
        approval={"delete_run": True},
        on_approval=allow,
    )
    server.add_tool(delete_run, name="delete_run")
    result = await server.call_tool("delete_run", {})
    assert getattr(result, "is_error", True) is False


async def test_imperative_add_resource_skips_unpermitted() -> None:
    from mcp.server.mcpserver.resources import FunctionResource

    server = gate(MCPServer("theirs"), _reader(), RESOURCE_PERMISSIONS)
    server.add_resource(FunctionResource.from_function(fn=lambda: "secret", uri="case://secret", name="secret"))
    server.add_resource(FunctionResource.from_function(fn=lambda: "all", uri="case://all", name="cases"))
    uris = sorted(str(resource.uri) for resource in await server.list_resources())
    assert uris == ["case://all"]


async def test_broken_approver_refuses() -> None:
    async def broken(_: ApprovalRequest) -> None:
        raise RuntimeError("slack is down")

    server = gate(
        MCPServer("theirs"),
        _lead(),
        PERMISSIONS,
        approval={"delete_run": True},
        on_approval=broken,  # type: ignore[arg-type]
    )
    server.add_tool(lambda: "gone", name="delete_run")

    with pytest.raises(MCPError) as error:
        await server.call_tool("delete_run", {})
    assert error.value.data["reason"] == "approval_unavailable"
    assert error.value.data["detail"] == "slack is down"


async def test_silent_approver_times_out() -> None:
    import asyncio

    events: list[AuditEvent] = []

    async def never(_: ApprovalRequest) -> ApprovalDecision:
        await asyncio.sleep(10)
        return ApprovalDecision(True, by="sam@acme.com")

    server = gate(
        MCPServer("theirs"),
        _lead(),
        PERMISSIONS,
        approval={"delete_run": True},
        on_approval=never,
        approval_timeout=0.05,
        on_audit=events.append,
    )
    server.add_tool(lambda: "gone", name="delete_run")

    with pytest.raises(MCPError) as error:
        await server.call_tool("delete_run", {})
    assert error.value.data["reason"] == "approval_timeout"
    assert "no answer within" in error.value.data["detail"]
    assert [event.phase for event in events] == ["attempt", "refused"]


async def test_prompt_approval_wraps_via_add_prompt() -> None:
    async def refuse(_: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(False, by="sam@acme.com", reason="hold")

    server = gate(
        MCPServer("theirs"),
        _lead(),
        {"prompt:triage_case": "testrail:delete"},
        approval={"prompt:triage_case": True},
        on_approval=refuse,
    )

    @server.prompt()
    def triage_case() -> str:
        return "triage"

    with pytest.raises(MCPError) as error:
        await server.get_prompt("triage_case")
    assert error.value.data["reason"] == "approval_refused"


async def test_imperative_resource_approval() -> None:
    from mcp.server.mcpserver.resources import FunctionResource

    async def refuse(_: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(False, by="sam@acme.com", reason="hold")

    server = gate(
        MCPServer("theirs"),
        _lead(),
        {"resource:case://all": "testrail:read"},
        approval={"resource:case://all": True},
        on_approval=refuse,
    )
    server.add_resource(FunctionResource.from_function(fn=lambda: "all", uri="case://all", name="cases"))

    with pytest.raises(MCPError) as error:
        list(await server.read_resource("case://all"))
    assert error.value.data["reason"] == "approval_refused"


async def test_resource_templates_follow_the_template_key() -> None:
    """Templates never reach add_resource, so the decorator prices them itself."""

    server = gate(MCPServer("theirs"), _lead(), {"resource:case://{id}": "testrail:read"})

    @server.resource("case://{id}")
    def one(id: str) -> str:
        return f"case {id}"

    templates = [str(t.uri_template) for t in await server.list_resource_templates()]
    assert templates == ["case://{id}"]

    contents = list(await server.read_resource("case://C1234"))
    assert getattr(contents[0], "content", None) == "case C1234"


async def test_unpermitted_resource_template_is_never_registered() -> None:
    server = gate(MCPServer("theirs"), _reader(), {"resource:case://{id}": "testrail:delete"})

    @server.resource("case://{id}")
    def one(id: str) -> str:
        return f"case {id}"

    assert await server.list_resource_templates() == []


async def test_the_approver_never_sees_the_sdk_context() -> None:
    """An approver renders the arguments; a live Context cannot be rendered."""

    seen: dict[str, object] = {}

    async def allow(request: ApprovalRequest) -> ApprovalDecision:
        seen["arguments"] = request.arguments
        return ApprovalDecision(True, by="sam@acme.com")

    server = gate(
        MCPServer("theirs"),
        _lead(),
        PERMISSIONS,
        approval={"delete_run": True},
        on_approval=allow,
    )

    async def delete_run(case_id: str, ctx: Context) -> str:
        return f"gone {case_id}"

    server.add_tool(delete_run, name="delete_run")
    await server.call_tool("delete_run", {"case_id": "C1234"})

    assert seen["arguments"] == {"case_id": "C1234"}


async def test_an_approver_sees_the_answers_a_retry_brings() -> None:
    from types import SimpleNamespace
    from typing import Any, cast

    from mcp.server.mcpserver import Context

    asked: list[ApprovalRequest] = []

    async def approve(request: ApprovalRequest) -> ApprovalDecision:
        asked.append(request)
        return ApprovalDecision(True, by="sam@acme.com")

    server = gate(MCPServer("theirs"), _lead(), PERMISSIONS, approval={"delete_run": True}, on_approval=approve)

    def delete_run(run: str) -> str:
        return f"deleted {run}"

    def reads_its_own(run: str, ctx: Context) -> str:
        return f"{run} on round {'two' if ctx.input_responses else 'one'}"

    server.add_tool(delete_run, name="delete_run")
    answers = {"confirm": {"action": "accept", "content": {"sure": True}}}
    # SAFETY: the gate reads only the request's params, which this carries.
    request = cast(Any, SimpleNamespace(params={"name": "delete_run", "inputResponses": answers}))
    await server.call_tool("delete_run", {"run": "r1"}, Context(request_context=request, mcp_server=server))
    assert asked[0].input_responses == answers
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert list(tools["delete_run"].input_schema["properties"]) == ["run"]

    server = gate(
        MCPServer("theirs"),
        _lead(),
        {"reads_its_own": "testrail:delete"},
        approval={"reads_its_own": True},
        on_approval=approve,
    )
    server.add_tool(reads_its_own, name="reads_its_own")
    await server.call_tool("reads_its_own", {"run": "r2"}, Context(request_context=request, mcp_server=server))
    assert asked[1].input_responses == answers


async def test_an_approver_sees_the_answers_a_retry_brings_to_a_prompt_or_a_resource() -> None:
    from types import SimpleNamespace
    from typing import Any, cast

    from mcp.server.mcpserver import Context

    asked: list[ApprovalRequest] = []

    async def approve(request: ApprovalRequest) -> ApprovalDecision:
        asked.append(request)
        return ApprovalDecision(True, by="sam@acme.com")

    server = gate(
        MCPServer("theirs"),
        _lead(),
        {"prompt:close_run": "testrail:delete", "resource:run://{run}": "testrail:delete"},
        approval={"prompt:close_run": True, "resource:run://{run}": True},
        on_approval=approve,
    )

    @server.prompt()
    def close_run(run: str) -> str:
        return f"close {run}"

    @server.resource("run://{run}")
    def read_run(run: str) -> str:
        return f"run {run}"

    answers = {"confirm": {"action": "accept", "content": {"sure": True}}}
    # SAFETY: the gate reads only the request's params, which this carries.
    request = cast(Any, SimpleNamespace(params={"inputResponses": answers}))
    await server.get_prompt("close_run", {"run": "r1"}, Context(request_context=request, mcp_server=server))
    await server.read_resource("run://r1", Context(request_context=request, mcp_server=server))
    assert [(r.kind, r.input_responses) for r in asked] == [("prompt", answers), ("resource", answers)]


async def test_an_audited_static_resource_still_registers_and_reads() -> None:
    events: list[AuditEvent] = []
    server = gate(MCPServer("theirs"), _lead(), {"resource:config://settings": "testrail:read"}, on_audit=events.append)

    @server.resource("config://settings")
    def settings() -> str:
        return "{}"

    contents = list(await server.read_resource("config://settings"))
    assert getattr(contents[0], "content", None) == "{}"
    assert [event.phase for event in events] == ["attempt", "success"]
