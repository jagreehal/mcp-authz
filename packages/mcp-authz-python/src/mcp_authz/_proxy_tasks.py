"""Who started each task, so a later request about it reaches it only for them.

A task outlives the call that started it, and its id is all a later
``tasks/get``, ``tasks/update``, ``tasks/cancel`` or subscription names. The upstream
answers every one of those on the service credential, so the proxy keeps who
started each task and answers about it to nobody else.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from .canonical_json import Json
from .policy import Principal

#: How long a task is kept when the upstream gives no ``ttlMs``, and the most any task is kept.
DEFAULT_TTL_MS = 60 * 60 * 1000
MAX_TTL_MS = 24 * 60 * 60 * 1000
#: The most tasks one in-memory store holds; the oldest goes first.
MAX_TASKS = 10_000

#: The requests about a task a tool call started. Each names it in ``taskId`` and ``Mcp-Name``.
TASK_METHODS = frozenset({"tasks/get", "tasks/update", "tasks/cancel"})


@dataclass(frozen=True, slots=True)
class TaskOwner:
    """Who started a task, on which server, through which tool."""

    server: str
    issuer: str
    sub: str
    tool: str
    #: The further permissions the starting call's arguments needed, which its owner must still hold.
    requires: tuple[str, ...] = ()


class TaskStore(Protocol):
    """Where a proxy keeps who started each task. Give every instance of a proxy the same store."""

    async def get(self, task_id: str) -> TaskOwner | None: ...

    async def set(self, task_id: str, owner: TaskOwner, ttl_ms: float) -> None: ...


class MemoryTaskStore:
    """One process's tasks, for a proxy that runs as a single instance."""

    def __init__(self) -> None:
        self._tasks: OrderedDict[str, tuple[TaskOwner, float]] = OrderedDict()

    async def get(self, task_id: str) -> TaskOwner | None:
        held = self._tasks.get(task_id)
        if held is None:
            return None
        if held[1] <= time.monotonic():
            del self._tasks[task_id]
            return None
        return held[0]

    async def set(self, task_id: str, owner: TaskOwner, ttl_ms: float) -> None:
        if len(self._tasks) >= MAX_TASKS:
            self._tasks.popitem(last=False)
        self._tasks[task_id] = (owner, time.monotonic() + ttl_ms / 1000)


def started_task(result: Mapping[str, Json]) -> tuple[str, float] | None:
    """The task a ``tools/call`` result started, with how long to keep it, or ``None`` when it started none."""

    task_id, ttl = result.get("taskId"), result.get("ttlMs")
    if result.get("resultType") != "task" or not isinstance(task_id, str) or not task_id:
        return None
    asked = ttl if isinstance(ttl, (int, float)) and not isinstance(ttl, bool) else DEFAULT_TTL_MS
    return task_id, min(max(float(asked), 0.0), MAX_TTL_MS)


def owns(owner: TaskOwner | None, principal: Principal, server: str) -> bool:
    """Whether this principal started the task on this server."""

    return owner is not None and (owner.server, owner.issuer, owner.sub) == (server, principal.issuer, principal.sub)


def out_of_reach(owner: TaskOwner, task_id: str, permission: str | None, principal: Principal) -> str | None:
    """What its owner now lacks to reach a task, or ``None`` when they still hold all of it.

    The tool's own permission, and whatever more the starting call's arguments
    needed: both are needed for as long as the task is reached.
    """

    if permission is None or not principal.can(permission):
        return f"the permission for '{owner.tool}', which started task '{task_id}'"
    lacked = next((needed for needed in owner.requires if not principal.can(needed)), None)
    return None if lacked is None else f"the permission '{lacked}', which task '{task_id}' was started with"


def tasks_named(method: str, name: str | None, params: Mapping[str, Json]) -> list[str] | None:
    """The tasks a request reaches, or ``None`` when it names them wrongly."""

    if method in TASK_METHODS:
        return [name] if name else None
    if method != "subscriptions/listen":
        return []
    notifications = params.get("notifications")
    return _listened(notifications.get("taskIds") if isinstance(notifications, Mapping) else None)


def _listened(task_ids: Json) -> list[str] | None:
    """The task ids a subscription asks to hear about: none, or ``None`` when they are not a list of strings."""

    if task_ids is None:
        return []
    if not isinstance(task_ids, list):
        return None
    named = [task_id for task_id in task_ids if isinstance(task_id, str)]
    return named if len(named) == len(task_ids) else None
