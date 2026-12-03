"""Dedicated WebSocket interface for read-only protocol observation."""

import asyncio
from collections.abc import Callable, Generator, Mapping
from concurrent.futures import Future
from contextlib import contextmanager
from dataclasses import dataclass
from json import dumps, loads
from logging import INFO, getLogger
from re import compile, fullmatch
from threading import Thread
from typing import cast
from uuid import uuid4

from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from .protocol_events import ProtocolFeed, SnapshotStart
from .protocol_registration import ProtocolRegistration, renew_registration

_VERSION = 1
_LOCAL_ORIGIN = compile(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]+)?")
_LOGGER = getLogger("6200.protocol.listener")
_LOGGER.setLevel(INFO)  # WebSocket frame debug logs can contain demo secrets.


@dataclass(frozen=True, slots=True)
class ProtocolWsSettings:
    host: str = "127.0.0.1"
    port: int = 8767

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "ProtocolWsSettings":
        defaults = cls()
        host = env.get("DEMO_PROTOCOL_WS_BIND_HOST", defaults.host).strip()
        raw_port = env.get("DEMO_PROTOCOL_WS_BIND_PORT", str(defaults.port)).strip()
        if not host:
            raise ValueError("DEMO_PROTOCOL_WS_BIND_HOST must be nonblank.")
        if not raw_port.isascii() or not raw_port.isdecimal() or len(raw_port) > 5:
            raise ValueError("DEMO_PROTOCOL_WS_BIND_PORT must be an integer between 1 and 65535.")
        port = int(raw_port)
        if not 1 <= port <= 65535:
            raise ValueError("DEMO_PROTOCOL_WS_BIND_PORT must be an integer between 1 and 65535.")
        return cls(host, port)


class _RequestError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code: str = code


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON fields.")
    return fields


def _subscription(frame: str | bytes) -> str:
    try:
        request = cast(object, loads(frame, object_pairs_hook=_unique_fields)) if isinstance(frame, str) else None
    except (ValueError, RecursionError):
        request = None
    if not isinstance(request, dict):
        raise _RequestError("invalid_request", "Expected a JSON object in a text frame.")
    fields = cast(dict[str, object], request)
    version = fields.get("version")
    operation = fields.get("type")
    if type(version) is not int or not isinstance(operation, str):
        raise _RequestError("invalid_request", "Expected an integer version and a string type.")
    if version != _VERSION:
        raise _RequestError("unsupported_version", "Supported protocol version is 1.")
    if operation != "subscribe":
        raise _RequestError("unsupported_request", "Supported request type is subscribe.")
    group_id = fields.get("group_id")
    if set(fields) != {"version", "type", "group_id"} or not isinstance(group_id, str) or not fullmatch(
        r"[A-Za-z0-9_-]{1,128}", group_id,
    ):
        raise _RequestError("invalid_request", "Expected only version, type, and a valid group_id.")
    return group_id


SnapshotReader = Callable[[str], Future[SnapshotStart | None]]


@contextmanager
def listen_protocol(
    settings: ProtocolWsSettings | None, read_snapshot: SnapshotReader,
    feed: ProtocolFeed | None = None,
    registration: ProtocolRegistration | None = None,
) -> Generator[int | None, None, None]:
    if settings is None:
        yield None
        return

    async def subscribe(group_id: str) -> SnapshotStart:
        try:
            start = await asyncio.wait_for(asyncio.wrap_future(read_snapshot(group_id)), timeout=3)
        except Exception:
            raise _RequestError("snapshot_unavailable", "Could not read the local snapshot. Try again.") from None
        if start is None:
            raise _RequestError("unknown_group", "No applied local state is available for that group.")
        return start

    async def observe(socket: ServerConnection) -> None:
        stream_id = str(uuid4())
        sequence = 0
        group_id: str | None = None
        cursor = 0

        async def send(payload: Mapping[str, object]) -> None:
            nonlocal sequence
            sequence += 1
            await socket.send(dumps({
                "version": _VERSION, "stream_id": stream_id, "sequence": sequence, **payload,
            }))

        try:
            while True:
                try:
                    subscribed = group_id is not None and feed is not None
                    frame = await asyncio.wait_for(socket.recv(), timeout=0.05 if subscribed else None)
                except TimeoutError:
                    pass
                else:
                    try:
                        requested_group = _subscription(frame)
                        group_id = None
                        start = await subscribe(requested_group)
                    except _RequestError as error:
                        await send({"type": "error", "code": error.code, "message": str(error)})
                    else:
                        payload: dict[str, object] = {"type": "snapshot", "snapshot": start.snapshot}
                        if start.recent_messages is not None:
                            payload["recent_messages"] = start.recent_messages
                        await send(payload)
                        group_id, cursor = requested_group, start.cursor

                if feed is not None and group_id is not None:
                    cursor, events = feed.after(cursor, group_id)
                    if events is None:
                        group_id = None
                        await send({"type": "error", "code": "event_gap",
                                    "message": "Event history was lost. Subscribe again for a fresh snapshot."})
                    else:
                        for event in events:
                            await send(event)
        except ConnectionClosed:
            pass

    ready: Future[int] = Future()
    stopped: Future[None] = Future()

    async def run_server() -> None:
        async with serve(
            observe, settings.host, settings.port, max_size=1024, max_queue=4,
            origins=[None, _LOCAL_ORIGIN], open_timeout=1, close_timeout=1, compression=None,
            logger=_LOGGER,
        ) as server:
            endpoint = cast(tuple[str, int] | tuple[str, int, int, int], server.sockets[0].getsockname())
            ready.set_result(endpoint[1])
            await asyncio.shield(asyncio.wrap_future(stopped))

    def run() -> None:
        try:
            asyncio.run(run_server())
        except Exception as error:
            if ready.done():
                raise
            ready.set_exception(error)

    thread = Thread(target=run, name="protocol-observer")
    thread.start()
    try:
        port = ready.result()
        with renew_registration(registration):
            yield port
    finally:
        stopped.set_result(None)
        thread.join()
