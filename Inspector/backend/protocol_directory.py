"""In-memory directory and fixed upstream routing for demo protocol feeds."""

import asyncio
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from hmac import compare_digest
from logging import INFO, getLogger
from time import monotonic
from typing import ClassVar, cast, final

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.websockets import WebSocketState
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import WebSocketException

_FEED_PATH = "/inspector/protocol/feed"
_LOGGER = getLogger("6200.protocol.relay")
_LOGGER.setLevel(INFO)  # WebSocket frame debug logs can contain demo message keys.


class Registration(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid", str_strip_whitespace=True)

    alias: str = Field(pattern=r"^[a-z0-9_-]{1,64}$")
    display_name: str = Field(min_length=1, max_length=80)


class RegisteredClient(Registration):
    websocket_path: str


@dataclass(frozen=True, slots=True)
class _Lease:
    client: RegisteredClient
    expires_at: float


@final
class ProtocolDirectory:
    def __init__(self, upstreams: Mapping[str, str], key: str = "", *,
                 ttl: float = 20, clock: Callable[[], float] = monotonic) -> None:
        self._upstreams = dict(upstreams)
        self._key = key.encode()
        self._ttl = ttl
        self._clock = clock
        self._leases: dict[str, _Lease] = {}

    def authorized(self, key: str) -> bool:
        return bool(self._key) and compare_digest(self._key, key.encode())

    def upstream(self, alias: str) -> str:
        upstream = self._upstreams.get(alias)
        if upstream is None:
            raise HTTPException(404, "Unknown demo client.")
        return upstream

    def renew(self, registration: Registration) -> None:
        alias = registration.alias
        _ = self.upstream(alias)
        client = RegisteredClient(alias=alias, display_name=registration.display_name,
                                  websocket_path=f"{_FEED_PATH}/{alias}")
        self._leases[alias] = _Lease(client, self._clock() + self._ttl)

    def active(self) -> list[RegisteredClient]:
        now = self._clock()
        self._leases = {alias: lease for alias, lease in self._leases.items() if lease.expires_at > now}
        return [self._leases[alias].client for alias in sorted(self._leases)]


async def _relay(browser: WebSocket, upstream: ClientConnection) -> None:
    async def to_client() -> None:
        while True:
            frame = await browser.receive()
            if frame["type"] == "websocket.disconnect":
                return
            payload = frame.get("text")
            await upstream.send(cast(str | bytes, payload if payload is not None else frame["bytes"]))

    async def to_browser() -> None:
        async for payload in upstream:
            if isinstance(payload, str):
                await browser.send_text(payload)
            else:
                await browser.send_bytes(payload)

    tasks = [asyncio.create_task(copy()) for copy in (to_client, to_browser)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            _ = task.cancel()
        _ = await asyncio.gather(*tasks, return_exceptions=True)


def protocol_routes(directory: ProtocolDirectory) -> APIRouter:
    router = APIRouter()

    @router.post("/internal/protocol/register", status_code=204)
    async def register(request: Request) -> None:
        if not directory.authorized(request.headers.get("x-demo-registration-key", "")):
            raise HTTPException(403, "Demo registration credential required.")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 2048:
                raise HTTPException(413, "Registration exceeds the size limit.")
            body.extend(chunk)
        try:
            registration = Registration.model_validate_json(body)
        except ValidationError:
            raise HTTPException(422, "Expected a client alias and display name.") from None
        directory.renew(registration)

    @router.get("/inspector/protocol/clients")
    async def list_clients() -> list[RegisteredClient]:
        return directory.active()

    @router.websocket(f"{_FEED_PATH}/{{alias:path}}")
    async def feed(browser: WebSocket, alias: str) -> None:
        upstream_url = directory.upstream(alias)
        scheme = "https" if browser.url.scheme == "wss" else "http"
        origin = browser.headers.get("origin")
        if origin and origin != f"{scheme}://{browser.url.netloc}":
            raise HTTPException(403, "Local inspector origin required.")
        accepted = False
        code = 1011
        try:
            async with connect(upstream_url, proxy=None, open_timeout=2, close_timeout=1,
                               logger=_LOGGER) as upstream:
                await browser.accept()
                accepted = True
                await _relay(browser, upstream)
                code = 1000
        except (OSError, TimeoutError, WebSocketException, WebSocketDisconnect):
            if not accepted:
                raise HTTPException(502, "Demo protocol listener unavailable.") from None
        finally:
            if accepted and browser.client_state is not WebSocketState.DISCONNECTED:
                try:
                    await browser.close(code)
                except (OSError, WebSocketDisconnect):
                    pass

    return router
