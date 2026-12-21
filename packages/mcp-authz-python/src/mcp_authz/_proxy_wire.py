"""The HTTP, JSON-RPC and server-sent event plumbing of the proxy.

Everything here reads or writes bytes on one side of the proxy. None of it
decides who may do what: that is ``mcp_authz.proxy``'s job.
"""

from __future__ import annotations

import codecs
import functools
import inspect
import json
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import TypeAlias

import httpx2

from ._asgi import Receive, Send, json_response
from .canonical_json import Json
from .definitions import dumps_exact, loads_exact

#: The protocol revision this proxy speaks, to callers and to the upstream.
PROTOCOL_VERSION = "2026-07-28"

#: A JSON-RPC message's object, or a result inside one.
Result: TypeAlias = Mapping[str, Json]
RequestId: TypeAlias = str | int | None


@dataclass(frozen=True, slots=True)
class Refused:
    """A result withheld whole: the client gets this JSON-RPC error in its place."""

    code: int
    message: str


#: A result rewritten, now or once awaited: the result itself when nothing changed.
Rewrite: TypeAlias = Callable[[Result], "Result | Refused | Awaitable[Result | Refused]"]
#: A message rewritten for one caller, itself when nothing changed, or ``None`` when it cannot be read.
Filter: TypeAlias = Callable[[Json], Awaitable[Result | None]]

#: Headers that must not survive a hop.
#:
#: ``authorization`` and ``cookie`` are the caller's credentials for *this*
#: proxy; forwarding either would hand a third-party upstream a token it was
#: never the audience for. The rest are hop-by-hop per RFC 9110 section 7.6.1 —
#: they describe the connection that just ended, not the one about to be opened
#: — plus ``host``, which the new URL decides.
DROPPED_ON_FORWARD = frozenset(
    {
        "authorization",
        "cookie",
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)

#: Two line terminators, which is what ends a server-sent event.
#:
#: Each may independently be CRLF, LF or a bare CR, so the nine combinations all
#: count — an upstream is under no obligation to be consistent between the two.
#: A lone CR only counts when no LF follows, or a single CRLF would decompose
#: into two terminators and every line would look like the end of an event.
_LINE_END = r"(?:\r\n|\r(?!\n)|\n)"
EVENT_END = re.compile(_LINE_END + _LINE_END)

#: The longest terminator is CRLF twice, so a boundary can straddle a chunk edge
#: by at most three characters. The scan steps back that far and no more.
_OVERLAP = 3


class Client:
    """The configured upstream client, or one opened for this exchange and closed after."""

    def __init__(self, shared: httpx2.AsyncClient | None) -> None:
        self._shared = shared
        self._owned: httpx2.AsyncClient | None = None

    async def __aenter__(self) -> httpx2.AsyncClient:
        if self._shared is not None:
            return self._shared
        self._owned = httpx2.AsyncClient()
        return self._owned

    async def __aexit__(self, *_: object) -> None:
        if self._owned is not None:
            await self._owned.aclose()


class DuplicateKeyError(ValueError):
    pass


def unique_keys(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
    # The json module has already unescaped each key, so "n\u0061me" and
    # "name" arrive here as the same string.
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise DuplicateKeyError
    return dict(pairs)


async def filter_message(payload: Json, rewrite: Rewrite) -> Result | None:
    """One JSON-RPC message with its result rewritten, or ``payload`` itself when nothing changed.

    ``None`` means this cannot tell what the message carries. An error reply and
    a progress notification carry no catalogue and pass through untouched;
    anything unrecognisable does not, because the whole point of reading the body
    is to know whether a capability is hiding in it.
    """

    if not isinstance(payload, Mapping):
        return None
    if "result" not in payload:
        return payload if "error" in payload or "method" in payload else None
    result = payload["result"]
    if not isinstance(result, Mapping):
        return None
    rewritten = rewrite(result)
    if inspect.isawaitable(rewritten):
        rewritten = await rewritten
    if isinstance(rewritten, Refused):
        error: Json = {"code": rewritten.code, "message": rewritten.message}
        return {"jsonrpc": "2.0", "id": payload.get("id"), "error": error}
    return payload if rewritten is result else {**payload, "result": rewritten}


async def stream_through(send: Send, response: httpx2.Response) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": response.status_code,
            "headers": response_headers(response),
        }
    )
    async for chunk in response.aiter_bytes():
        await send({"type": "http.response.body", "body": chunk, "more_body": True})
    await send({"type": "http.response.body", "body": b""})


async def stream_events(
    send: Send,
    response: httpx2.Response,
    filter_payload: Filter,
    max_event_bytes: int,
    method: str | None,
    request_id: str | int | None,
    headers: list[tuple[bytes, bytes]],
) -> None:
    """Rewrite a listing, discovery or tool result carried over SSE, event by event as it arrives.

    Streamed rather than buffered: the body is an upstream's to size, and reading
    it to the end before answering would both hold a catalogue hostage to a slow
    server and let that server decide how much memory this process spends.
    """

    await send(
        {
            "type": "http.response.start",
            "status": response.status_code,
            "headers": headers,
        }
    )
    events = _EventFilter(filter_payload, max_event_bytes, method, request_id)
    async for piece in _filtered_events(response.aiter_bytes(), events):
        await send({"type": "http.response.body", "body": piece, "more_body": True})
    await send({"type": "http.response.body", "body": b""})


async def _filtered_events(chunks: AsyncIterator[bytes], events: _EventFilter) -> AsyncIterator[bytes]:
    async for chunk in chunks:
        for piece in await events.feed(chunk):
            yield piece
        if events.refused:
            return
    for piece in await events.finish():
        yield piece


class _EventFilter:
    """One stream's events, each rewritten once its terminator arrives."""

    def __init__(self, filter_payload: Filter, max_event_bytes: int, method: str | None, request_id: RequestId) -> None:
        self._filter_payload = filter_payload
        self._max_event_bytes = max_event_bytes
        self._method = method
        self._request_id = request_id
        self._decoder = codecs.getincrementaldecoder("utf-8")()
        self._buffered = ""
        # Where the search for a terminator has already looked, and how many bytes
        # the pending event holds. Both are carried rather than recomputed:
        # rescanning the whole buffer on every chunk is quadratic in the number of
        # chunks, and an upstream chooses the chunk size. Bytes rather than
        # `len(str)`, which for anything outside ASCII reads a byte cap as larger
        # than it is.
        self._buffered_bytes = 0
        self._scanned = 0
        self._started = False
        #: Set once an event broke the cap: nothing follows the refusal.
        self.refused = False

    async def feed(self, chunk: bytes) -> list[bytes]:
        text = self._decoder.decode(chunk)
        if not self._started:
            self._started = True
            # A stream may open with a byte-order mark. Left in place it becomes
            # part of the first field name, so `data:` stops looking like `data:`
            # and the event is passed through unread.
            text = text.removeprefix("\ufeff")
        self._buffered += text
        self._buffered_bytes += len(text.encode())
        pieces = await self._complete_events()
        if not self.refused and self._buffered_bytes > self._max_event_bytes:
            # An event with no end is an event this would have to hold entirely
            # to read. Refusing bounds what a broken or hostile upstream can
            # spend here.
            pieces.append(self._too_big())
        return pieces

    async def finish(self) -> list[bytes]:
        self._buffered += self._decoder.decode(b"", True)
        if not self._buffered.strip():
            return []
        if self._buffered_bytes > self._max_event_bytes:
            return [self._too_big()]
        return [(await self._filter_event(self._buffered)).encode()]

    async def _complete_events(self) -> list[bytes]:
        pieces: list[bytes] = []
        while (found := self._next_end()) is not None:
            block = self._buffered[: found.start()]
            # Measured before the event is filtered, not after it is emitted.
            # Checking only the unterminated case makes the cap a question of how
            # the transport happened to split the stream, which is the upstream's
            # choice to make.
            if len(block.encode()) > self._max_event_bytes:
                return [*pieces, self._too_big()]
            self._buffered_bytes -= len(self._buffered[: found.end()].encode())
            self._buffered = self._buffered[found.end() :]
            self._scanned = 0
            pieces.append((await self._filter_event(block) + found.group(0)).encode())
        return pieces

    def _next_end(self) -> re.Match[str] | None:
        found = EVENT_END.search(self._buffered, max(0, self._scanned - _OVERLAP))
        # A trailing lone CR may be the first half of a CRLF still in flight,
        # so it waits for the next chunk rather than being read as an end.
        if found is None or (self._buffered.endswith("\r") and found.end() == len(self._buffered)):
            self._scanned = len(self._buffered)
            return None
        return found

    def _too_big(self) -> bytes:
        self.refused = True
        body = _unfilterable_body(f"{self._method} sent an event over {self._max_event_bytes} bytes", self._request_id)
        return f"event: message\ndata: {json.dumps(body)}\n\n".encode()

    async def _filter_event(self, block: str) -> str:
        data, rest = _fields(block)
        if not data:
            return block
        try:
            payload = loads_exact("\n".join(data))
        except json.JSONDecodeError:
            body = _unfilterable_body(f"{self._method} carried an unreadable event", self._request_id)
            return f"event: message\ndata: {json.dumps(body)}"
        filtered = await self._filter_payload(payload)
        if filtered is payload:
            return block  # untouched: sent as it arrived
        replaced = (
            filtered
            if filtered is not None
            else _unfilterable_body(f"{self._method} carried an unrecognisable event", self._request_id)
        )
        return "\n".join([*rest, f"data: {dumps_exact(replaced)}"])


def _fields(block: str) -> tuple[list[str], list[str]]:
    """An event's `data` values, and its other lines as they came."""

    data: list[str] = []
    rest: list[str] = []
    # Any of CRLF, LF or a bare CR ends a line (WHATWG server-sent events).
    for line in re.split(r"\r\n|\n|\r", block):
        if line.startswith(":"):
            continue
        separator = line.find(":")
        field = line if separator == -1 else line[:separator]
        if field == "data":
            data.append(("" if separator == -1 else line[separator + 1 :]).removeprefix(" "))
        elif line:
            rest.append(line)
    return data, rest


async def send_rewritten(
    send: Send,
    response: httpx2.Response,
    rewrite: Rewrite,
    limit: int,
    method: str | None,
    request_id: RequestId,
    headers: list[tuple[bytes, bytes]],
) -> None:
    """The upstream's answer with its result rewritten, as JSON or as an event stream."""

    content_type = response.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        await stream_events(
            send, response, functools.partial(filter_message, rewrite=rewrite), limit, method, request_id, headers
        )
        return
    if "application/json" not in content_type and "+json" not in content_type:
        # A body this cannot read is one it cannot hide anything from or
        # check. Passing it through would serve the full catalogue to
        # everyone the day an upstream changes its content type.
        await unfilterable(send, f"{method} came back as '{content_type or 'no content type'}'", request_id)
        return
    raw = await read_capped(response, limit)
    payload, filtered = await _read_filtered(raw, rewrite)
    if raw is None or filtered is None:
        await unfilterable(send, f"{method} was over {limit} bytes or not readable as JSON-RPC", request_id)
        return
    # The upstream's own headers survive (a session id belongs to the client,
    # not to us), minus the framing that described the body we just replaced.
    # What nothing changed goes out as it came in, byte for byte.
    body = raw if filtered is payload else dumps_exact(filtered).encode()
    kept = [(key, value) for key, value in headers if key.lower() != b"content-type"]
    await send(
        {
            "type": "http.response.start",
            "status": response.status_code,
            "headers": [(b"content-type", b"application/json"), *kept],
        }
    )
    await send({"type": "http.response.body", "body": body})


async def _read_filtered(raw: bytes | None, rewrite: Rewrite) -> tuple[Json, Result | None]:
    """The message as read and as rewritten; the second is ``None`` when it could not be read."""

    if raw is None:
        return None, None
    try:
        payload = loads_exact(raw)
    except json.JSONDecodeError:
        return None, None
    return payload, await filter_message(payload, rewrite)


def response_headers(response: httpx2.Response) -> list[tuple[bytes, bytes]]:
    """The upstream's headers minus the framing that described a body we replaced.

    A filtered listing is shorter than what arrived, and the client already
    decoded any `content-encoding`, so copying either header across would
    describe the old body: a caller would read a truncated response, or try to
    gunzip plain JSON. The hop-by-hop headers go for the same reason they do on
    the way out — they describe a connection that has ended.
    """

    return [
        (key.encode("latin-1"), value.encode("latin-1"))
        for key, value in response.headers.items()
        if key.lower() not in DROPPED_ON_FORWARD and key.lower() != "content-encoding"
    ]


#: Cache validators and directives that described the upstream's body, not the
#: one this wrote for one caller.
_UPSTREAM_CACHING = frozenset({b"cache-control", b"etag", b"last-modified", b"expires"})


def rewritten_headers(response: httpx2.Response) -> list[tuple[bytes, bytes]]:
    """Headers for a body rewritten for one caller: never cached for another."""

    kept = [(key.lower(), value) for key, value in response_headers(response)]
    return [*(item for item in kept if item[0] not in _UPSTREAM_CACHING), (b"cache-control", b"private, no-store")]


async def read_capped(response: httpx2.Response, limit: int) -> bytes | None:
    raw = bytearray()
    async for chunk in response.aiter_bytes():
        raw.extend(chunk)
        if len(raw) > limit:
            return None
    return bytes(raw)


def result_of(raw: bytes, content_type: str) -> Result | None:
    """The result of the proxy's own request, read from JSON or from an event stream."""

    try:
        messages = _messages(raw.decode("utf-8").removeprefix("\ufeff"), content_type)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    for message in messages:
        result = message.get("result") if isinstance(message, Mapping) and message.get("id") == 1 else None
        if isinstance(result, Mapping):
            return result
    return None


def _messages(text: str, content_type: str) -> list[Json]:
    if "text/event-stream" not in content_type:
        return [json.loads(text)]
    messages: list[Json] = []
    for block in EVENT_END.split(text):
        lines = re.split(r"\r\n|\n|\r", block)
        data = [line[5:].removeprefix(" ") for line in lines if line.startswith("data:")]
        if data:
            messages.append(json.loads("\n".join(data)))
    return messages


async def legacy(send: Send, request_id: str | int | None) -> None:
    await protocol_error(
        send,
        400,
        -32600,
        f"Invalid Request: this proxy speaks MCP {PROTOCOL_VERSION} only, so a request needs its "
        "MCP-Protocol-Version and Mcp-Method headers and the per-request _meta envelope.",
        request_id,
    )


def request_id_of(payload: Json) -> RequestId:
    if not isinstance(payload, Mapping):
        return None
    value = payload.get("id")
    return value if isinstance(value, (str, int)) else None


def request_id_from(body: bytes) -> str | int | None:
    try:
        return request_id_of(json.loads(body or b"null"))
    except json.JSONDecodeError:  # pragma: no cover - the body already parsed once
        return None


def _unfilterable_body(because: str, request_id: RequestId) -> dict[str, Json]:
    """A refusal the client can match to what it asked.

    An error carrying ``id: null`` answers no pending request, so a client is
    entitled to ignore it — and then waits on a listing that will never arrive
    for as long as the stream stays open. The id comes from the request body
    this already validated.
    """

    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": -32010,
            "message": f"Bad Gateway: this response could not be filtered — {because}.",
        },
    }


async def unfilterable(send: Send, because: str, request_id: str | int | None) -> None:
    """A catalogue withheld.

    Absence from a listing is not the security boundary — naming a hidden
    capability is still refused — but a listing served unfiltered hands every
    caller the map, so an unreadable one fails closed rather than through.
    """

    await json_response(send, 502, _unfilterable_body(because, request_id))


async def disconnected(receive: Receive) -> None:
    """Returns once the client has gone. The request body is already read."""

    while (await receive())["type"] != "http.disconnect":
        pass


async def maybe_await(result: Awaitable[None] | None) -> None:
    """A sink may be sync or async: a logger call is not worth a coroutine."""

    if inspect.isawaitable(result):
        await result


async def protocol_error(
    send: Send,
    status: int,
    code: int,
    message: str,
    request_id: str | int | None = None,
    reason: str | None = None,
) -> None:
    """A JSON-RPC error, with a ``reason`` a client can act on where the code alone does not tell it apart."""

    error: dict[str, Json] = {"code": code, "message": message}
    if reason is not None:
        error["data"] = {"reason": reason}
    await json_response(send, status, {"jsonrpc": "2.0", "id": request_id, "error": error})
