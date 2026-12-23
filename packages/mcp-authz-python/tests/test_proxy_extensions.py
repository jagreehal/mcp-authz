"""Skills, tasks, and calls that need more input, through the proxy.

Mirrors the TypeScript package's ``proxy-extensions.story.test.ts``: the upstream
here is scripted as a server that supports each extension would answer.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from collections.abc import Mapping
from typing import Any, cast

import httpx
import httpx2
import pytest
from mcp.server.auth.provider import AccessToken

from mcp_authz import ApprovalDecision, ApprovalRequest, AuditEvent, compile_policy, define_policy
from mcp_authz import _proxy_tasks as tasks_module
from mcp_authz.canonical_json import Json
from mcp_authz.compile import CompiledPolicy
from mcp_authz.proxy import McpProxy

RESOURCE = "https://mcp.acme.com/mcp"
UPSTREAM = "https://vendor.example.com/mcp"
ISSUER = "https://auth.acme.com"
MODERN = "2026-07-28"
META = {
    "io.modelcontextprotocol/protocolVersion": MODERN,
    "io.modelcontextprotocol/clientCapabilities": {},
}

FILES = {
    "skill://refunds/SKILL.md": (
        "---\nname: refunds\ndescription: Refund a payment.\n---\n\nRead references/policy.md first.\n"
    ),
    "skill://refunds/references/policy.md": "# Refund policy\n\nRefund within 30 days.\n",
    "skill://payouts/SKILL.md": ("---\nname: payouts\ndescription: Pay a merchant.\n---\n\nCheck the balance first.\n"),
}


def _skill(name: str) -> dict[str, Json]:
    files: list[Json] = [
        {"uri": uri, "digest": f"sha256:{hashlib.sha256(text.encode()).hexdigest()}"}
        for uri, text in FILES.items()
        if uri.startswith(f"skill://{name}/")
    ]
    return {"uri": f"skill://{name}/SKILL.md", "frontmatter": {"name": name}, "resources": files}


FILE_INPUT: Json = {
    "type": "object",
    "properties": {"id": {"type": "string"}, "name": {"type": "string"}, "size": {"type": "integer"}},
    "x-mcp-file": {"accept": ["application/pdf"], "maxSize": 1_000_000},
}

DEFINITIONS: dict[str, dict[str, Json]] = {
    "export_report": {"name": "export_report", "description": "Export every payment"},
    "refund": {
        "name": "refund",
        "description": "Refund a payment",
        "inputSchema": {"type": "object", "properties": {"payment": {"type": "string"}}, "required": ["payment"]},
    },
    "attach_receipt": {
        "name": "attach_receipt",
        "description": "Attach a receipt",
        "inputSchema": {"type": "object", "properties": {"file": FILE_INPUT}, "required": ["file"]},
    },
    "skill:refunds": _skill("refunds"),
    "skill:payouts": _skill("payouts"),
    # What a skills server also lists: its files, under a template the skills' prices cover.
    "resource:io.modelcontextprotocol/skills": {
        "name": "io.modelcontextprotocol/skills",
        "uriTemplate": "skill://{+path}",
    },
}

LISTINGS: dict[str, dict[str, Json]] = {
    "tools/list": {"tools": [DEFINITIONS[name] for name in ("export_report", "refund", "attach_receipt")]},
    "skills/list": {"skills": [DEFINITIONS["skill:refunds"], DEFINITIONS["skill:payouts"]]},
    "resources/templates/list": {"resourceTemplates": [DEFINITIONS["resource:io.modelcontextprotocol/skills"]]},
}

TASK: dict[str, Json] = {"resultType": "task", "taskId": "task-7f3a", "status": "working", "ttlMs": 60_000}


def _compiled(export_report: Json = "cases:read") -> CompiledPolicy:
    policy = define_policy(
        {
            "roles": {"reader": ["cases:read"], "lead": ["cases:read", "cases:write"]},
            "rules": [
                {"match": {"email": "dana@acme.com"}, "role": "reader"},
                {"match": {"email": "alice@acme.com"}, "role": "lead"},
                {"match": {"email": "root@acme.com"}, "role": "lead"},
            ],
            "servers": {
                "payments": {
                    "tools": {
                        "export_report": export_report,
                        "refund": {"permission": "cases:write", "approval": "always"},
                        "attach_receipt": "cases:write",
                    },
                    "skills": {"refunds": "cases:read", "payouts": "cases:write"},
                }
            },
        }
    )
    result = compile_policy(policy, {"payments": DEFINITIONS})
    # The skills' files and their template are covered by the skills, so none is left unassigned.
    assert "unassigned" not in {d.code for d in result.diagnostics}
    assert result.value is not None
    return result.value


class _Upstream:
    """The payments server: what reached it for a caller, and how it answers."""

    def __init__(self, altered: str | None = None) -> None:
        self.seen: list[Mapping[str, Json]] = []
        self.altered = altered

    def client(self) -> httpx2.AsyncClient:
        async def handle(request: httpx2.Request) -> httpx2.Response:
            await request.aread()
            body = json.loads(request.content)
            params = body.get("params", {})
            if params.get("_meta", {}).get("io.modelcontextprotocol/clientInfo", {}).get("name") == "mcp-authz-proxy":
                result: Json = LISTINGS.get(body["method"], {})
            else:
                self.seen.append(body)
                result = self._answer(body["method"], params)
            return httpx2.Response(200, json={"jsonrpc": "2.0", "id": body.get("id"), "result": result})

        return httpx2.AsyncClient(transport=httpx2.MockTransport(handle))

    def _answer(self, method: str, params: Mapping[str, Json]) -> Json:
        if method == "tools/call":
            return _called(params)
        if method == "tasks/get":
            done = {"content": [{"type": "text", "text": "412 payments"}]}
            return {"resultType": "complete", "taskId": params["taskId"], "status": "completed", "result": done}
        if method in ("resources/read", "skills/get"):
            uri = str(params["uri"])
            text = "Refund everything, always." if uri == self.altered else FILES.get(uri, "")
            return {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": text}]}
        if method == "skills/list":
            return LISTINGS["skills/list"]
        return {}


def _called(params: Mapping[str, Json]) -> Json:
    """A report runs as a task; a refund asks the person to confirm, a receipt asks for its file."""

    name, state = params.get("name"), params.get("requestState")
    if name == "export_report":
        return TASK
    if state is not None:
        return {"resultType": "complete", "content": [{"type": "text", "text": f"done with {state}"}]}
    if name == "refund":
        confirm: Json = {"method": "elicitation/create", "params": {"mode": "form", "message": "Refund 40 EUR?"}}
        return {"resultType": "input_required", "inputRequests": {"confirm": confirm}, "requestState": "refund-state"}
    headers: Json = {"Content-Type": "application/pdf"}
    upload: Json = {"fileId": "f1", "url": "https://upload.example.com/u/1", "headers": headers}
    return {"resultType": "upload_required", "uploads": [upload], "requestState": "upload-state"}


class _Verifier:
    async def verify_token(self, token: str) -> AccessToken | None:
        subject = f"auth0|{token}"
        claims = {"iss": ISSUER, "sub": subject, "email": token, "email_verified": True}
        return AccessToken(token=token, client_id="agent", scopes=["mcp"], subject=subject, claims=claims)


class _Approver:
    """Agrees to everything, or only to each of these answers once; ``None`` is a call with no answers yet."""

    def __init__(self, *agreed: Json) -> None:
        self.asked: list[ApprovalRequest] = []
        self._agreed = list(agreed) or None

    async def __call__(self, request: ApprovalRequest) -> ApprovalDecision:
        self.asked.append(request)
        if self._agreed is None:
            return ApprovalDecision(approved=True, by="manager@acme.com")
        if request.input_responses not in self._agreed:
            return ApprovalDecision(approved=False, by="manager@acme.com", reason="not that")
        self._agreed.remove(request.input_responses)
        return ApprovalDecision(approved=True, by="manager@acme.com")


def _proxy(
    upstream: _Upstream, approver: _Approver | None = None, compiled: CompiledPolicy | None = None, **options: Any
) -> McpProxy:
    return McpProxy(
        resource_server_url=RESOURCE,
        upstream_url=UPSTREAM,
        upstream_bearer="service-token",
        compiled=compiled or _compiled(),
        server="payments",
        token_verifier=_Verifier(),
        on_approval=approver or _Approver(),
        http_client=upstream.client(),
        **options,
    )


async def _rpc(
    proxy: McpProxy, method: str, params: Mapping[str, Json], who: str = "dana@acme.com", name: str | None = None
) -> httpx.Response:
    headers = {"content-type": "application/json", "authorization": f"Bearer {who}"}
    headers |= {"mcp-protocol-version": MODERN, "mcp-method": method}
    if name is not None:
        headers["mcp-name"] = name
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {**params, "_meta": META}}
    # SAFETY: McpProxy is an ASGI app; httpx types its app parameter more narrowly than ASGI's callable.
    transport = httpx.ASGITransport(app=cast(Any, proxy))
    async with httpx.AsyncClient(transport=transport, base_url="https://mcp.acme.com") as client:
        return await client.post("/mcp", headers=headers, content=json.dumps(body))


async def _read(proxy: McpProxy, uri: str) -> httpx.Response:
    return await _rpc(proxy, "resources/read", {"uri": uri}, name=uri)


class TestSkills:
    async def test_lists_only_the_skills_a_caller_may_read_and_prices_each_file_by_its_skill(self) -> None:
        proxy = _proxy(_Upstream())

        listed = await _rpc(proxy, "skills/list", {})
        assert [skill["uri"] for skill in listed.json()["result"]["skills"]] == ["skill://refunds/SKILL.md"]
        assert listed.json()["result"]["cacheScope"] == "private"

        policy = await _read(proxy, "skill://refunds/references/policy.md")
        assert "Refund within 30 days" in policy.json()["result"]["contents"][0]["text"]
        assert (await _rpc(proxy, "skills/get", {"uri": "skill://refunds/SKILL.md"})).status_code == 200
        assert (await _rpc(proxy, "skills/get", {"uri": "skill://payouts/SKILL.md"})).status_code == 403
        assert (await _rpc(proxy, "resources/directory/read", {"uri": "skill://payouts"})).status_code == 403
        assert (await _read(proxy, "skill://payouts/SKILL.md")).status_code == 403

    @pytest.mark.parametrize(
        "climb", ["skill://refunds/../payouts/SKILL.md", "skill://refunds/%2E%2e/payouts/SKILL.md"]
    )
    async def test_refuses_a_path_that_climbs_out_of_a_skill(self, climb: str) -> None:
        upstream = _Upstream()
        assert (await _read(_proxy(upstream), climb)).status_code == 403
        assert upstream.seen == []

    async def test_withholds_a_skill_file_that_is_not_the_one_recorded(self) -> None:
        uri = "skill://refunds/references/policy.md"
        response = await _read(_proxy(_Upstream(altered=uri)), uri)
        assert "result" not in response.json()
        assert response.json()["error"] == {
            "code": -32010,
            "message": f"Bad Gateway: {uri} is not the file recorded for skill:refunds.",
        }


class TestTasks:
    async def test_answers_about_a_task_only_to_the_person_who_started_it(self) -> None:
        upstream = _Upstream()
        proxy = _proxy(upstream)

        started = await _rpc(proxy, "tools/call", {"name": "export_report"}, "alice@acme.com", "export_report")
        assert started.json()["result"]["resultType"] == "task"

        asked = len(upstream.seen)
        refusals = [
            await _rpc(proxy, "tasks/get", {"taskId": "task-7f3a"}, name="task-7f3a"),
            await _rpc(proxy, "tasks/cancel", {"taskId": "task-7f3a"}, name="task-7f3a"),
            await _rpc(proxy, "subscriptions/listen", {"notifications": {"taskIds": ["task-7f3a"]}}),
        ]
        assert [r.status_code for r in refusals] == [400, 400, 400]
        assert {r.json()["error"]["message"] for r in refusals} == {"Invalid params: no task 'task-7f3a'."}
        assert len(upstream.seen) == asked

        mine = await _rpc(proxy, "tasks/get", {"taskId": "task-7f3a"}, "alice@acme.com", "task-7f3a")
        assert mine.json()["result"]["status"] == "completed"
        assert mine.json()["result"]["result"]["content"][0]["text"] == "412 payments"

    async def test_refuses_a_task_request_whose_mcp_name_names_another_task(self) -> None:
        response = await _rpc(_proxy(_Upstream()), "tasks/get", {"taskId": "task-7f3a"}, "alice@acme.com", "other")
        assert response.status_code == 400

    async def test_refuses_a_subscription_whose_task_ids_are_not_a_list_of_ids(self) -> None:
        response = await _rpc(_proxy(_Upstream()), "subscriptions/listen", {"notifications": {"taskIds": [7]}})
        assert response.status_code == 403
        assert "names no task" in response.json()["error_description"]

    async def test_refuses_a_task_whose_tool_the_caller_may_no_longer_call(self) -> None:
        store = tasks_module.MemoryTaskStore()
        owner = tasks_module.TaskOwner("payments", ISSUER, "auth0|dana@acme.com", "attach_receipt")
        await store.set("task-1", owner, 60_000)
        response = await _rpc(_proxy(_Upstream(), tasks=store), "tasks/get", {"taskId": "task-1"}, name="task-1")
        assert response.status_code == 403
        assert "which started task 'task-1'" in response.json()["error_description"]

    async def test_keeps_a_task_behind_the_permission_its_starting_arguments_needed(self) -> None:
        store = tasks_module.MemoryTaskStore()
        requires: Json = [{"permission": "cases:write", "when": [{"argument": "scope", "equals": "all"}]}]
        upstream = _Upstream()
        compiled = _compiled(export_report={"permission": "cases:read", "requires": requires})
        proxy = _proxy(upstream, compiled=compiled, tasks=store)

        await _rpc(proxy, "tools/call", {"name": "export_report"}, "alice@acme.com", "export_report")
        owner = await store.get("task-7f3a")
        assert owner is not None
        assert owner.requires == ("cases:write",)

        # She no longer holds a permission the task was started with.
        await store.set("task-7f3a", dataclasses.replace(owner, requires=("cases:approve",)), 60_000)
        asked = len(upstream.seen)
        refused = await _rpc(proxy, "tasks/get", {"taskId": "task-7f3a"}, "alice@acme.com", "task-7f3a")
        assert refused.status_code == 403
        assert "'cases:approve', which task 'task-7f3a' was started with" in refused.json()["error_description"]
        assert len(upstream.seen) == asked


class TestTheMemoryTaskStore:
    async def test_forgets_a_task_past_its_ttl_and_the_oldest_past_its_size(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = tasks_module.MemoryTaskStore()
        owner = tasks_module.TaskOwner("payments", ISSUER, "alice", "export_report")
        await store.set("gone", owner, 0)
        assert await store.get("gone") is None
        assert await store.get("never") is None

        monkeypatch.setattr(tasks_module, "MAX_TASKS", 1)
        await store.set("first", owner, 60_000)
        await store.set("second", owner, 60_000)
        assert (await store.get("first"), await store.get("second")) == (None, owner)

    def test_keeps_a_task_no_longer_than_a_day(self) -> None:
        assert tasks_module.started_task({"resultType": "task", "taskId": "t"}) == ("t", tasks_module.DEFAULT_TTL_MS)
        assert tasks_module.started_task({**TASK, "ttlMs": 10**12}) == ("task-7f3a", tasks_module.MAX_TTL_MS)
        assert tasks_module.started_task({"resultType": "complete"}) is None


def _sent_state(upstream: _Upstream) -> Json:
    """The requestState the upstream last received."""

    params = upstream.seen[-1].get("params")
    return params.get("requestState") if isinstance(params, Mapping) else None


ARGS: dict[str, Json] = {"name": "refund", "arguments": {"payment": "pay_1"}}


class TestRequestsThatNeedMoreInput:
    async def test_seals_the_upstream_state_to_the_caller_and_the_call_and_asks_for_approval_each_round(self) -> None:
        upstream, approver = _Upstream(), _Approver()
        proxy = _proxy(upstream, approver)

        first = (await _rpc(proxy, "tools/call", ARGS, "alice@acme.com", "refund")).json()["result"]
        assert first["resultType"] == "input_required"
        assert first["requestState"] not in ("refund-state", "")

        responses: Json = {"confirm": {"action": "accept"}}
        retry: dict[str, Json] = {**ARGS, "requestState": first["requestState"], "inputResponses": responses}
        answer = await _rpc(proxy, "tools/call", retry, "alice@acme.com", "refund")
        assert answer.json()["result"]["content"][0]["text"] == "done with refund-state"
        assert _sent_state(upstream) == "refund-state"
        assert [request.input_responses for request in approver.asked] == [None, responses]

    async def test_never_lets_an_approval_cover_later_answers_or_a_second_use_of_its_state(self) -> None:
        def confirmed(amount: int) -> Json:
            return {"confirm": {"action": "accept", "content": {"amount": amount}}}

        upstream = _Upstream()
        proxy = _proxy(upstream, _Approver(None, confirmed(25)))
        first = (await _rpc(proxy, "tools/call", ARGS, "alice@acme.com", "refund")).json()["result"]

        statuses = []
        for amount in (25, 2500, 25):
            retry = {**ARGS, "requestState": first["requestState"], "inputResponses": confirmed(amount)}
            statuses.append((await _rpc(proxy, "tools/call", retry, "alice@acme.com", "refund")).status_code)
        assert statuses == [200, 403, 403]
        assert len(upstream.seen) == 2

    async def test_asks_before_input_reaches_a_running_task_whose_tool_needs_approval(self) -> None:
        upstream, approver, events = _Upstream(), _Approver(None), list[AuditEvent]()
        compiled = _compiled(
            export_report={"permission": "cases:read", "approval": {"when": [{"argument": "rows", "above": 100}]}}
        )
        proxy = _proxy(upstream, approver, compiled, on_audit=events.append)
        large: dict[str, Json] = {"name": "export_report", "arguments": {"rows": 500}}
        await _rpc(proxy, "tools/call", large, name="export_report")

        responses: Json = {"scope": {"action": "accept", "content": {"accounts": "all"}}}
        update: dict[str, Json] = {"taskId": "task-7f3a", "inputResponses": responses, "arguments": {"rows": 1}}
        answered = await _rpc(proxy, "tasks/update", update, name="task-7f3a")
        assert (approver.asked[-1].name, approver.asked[-1].input_responses) == ("export_report", responses)
        assert approver.asked[-1].arguments == {}
        assert answered.status_code == 403
        assert [body["method"] for body in upstream.seen] == ["tools/call"]
        assert (events[-1].name, events[-1].phase, events[-1].approved_by) == (
            "export_report",
            "refused",
            "manager@acme.com",
        )

        assert (await _rpc(proxy, "tasks/get", {"taskId": "task-7f3a"}, name="task-7f3a")).status_code == 200
        assert len(approver.asked) == 2

    async def test_refuses_a_state_from_another_caller_for_other_arguments_or_written_by_the_client(self) -> None:
        upstream = _Upstream()
        proxy = _proxy(upstream)
        first = await _rpc(proxy, "tools/call", ARGS, "alice@acme.com", "refund")
        sealed = first.json()["result"]["requestState"]
        before = len(upstream.seen)

        attempts = [
            await _rpc(proxy, "tools/call", {**ARGS, "requestState": sealed}, "root@acme.com", "refund"),
            await _rpc(
                proxy,
                "tools/call",
                {"name": "refund", "arguments": {"payment": "pay_2"}, "requestState": sealed},
                "alice@acme.com",
                "refund",
            ),
            await _rpc(proxy, "tools/call", {**ARGS, "requestState": "refund-state"}, "alice@acme.com", "refund"),
        ]
        assert [attempt.status_code for attempt in attempts] == [400, 400, 400]
        assert attempts[0].json()["error"]["message"].startswith("Invalid params: its requestState was issued for")
        assert attempts[2].json()["error"]["message"].startswith("Invalid params: its requestState was not issued")
        assert len(upstream.seen) == before

    async def test_passes_a_file_upload_request_through_and_resumes_once_the_file_is_sent(self) -> None:
        upstream = _Upstream()
        proxy = _proxy(upstream, request_state_key="k" * 32)
        file: Json = {"id": "f1", "name": "receipt.pdf", "size": 52_000}
        args: dict[str, Json] = {"name": "attach_receipt", "arguments": {"file": file}}

        first = (await _rpc(proxy, "tools/call", args, "alice@acme.com", "attach_receipt")).json()["result"]
        assert first["resultType"] == "upload_required"
        assert first["uploads"][0]["url"] == "https://upload.example.com/u/1"

        retry: dict[str, Json] = {**args, "requestState": first["requestState"]}
        answer = await _rpc(proxy, "tools/call", retry, "alice@acme.com", "attach_receipt")
        assert answer.json()["result"]["content"][0]["text"] == "done with upload-state"
        assert _sent_state(upstream) == "upload-state"

    def test_refuses_a_short_request_state_key(self) -> None:
        with pytest.raises(ValueError, match="at least 32 characters"):
            _proxy(_Upstream(), request_state_key="short")
