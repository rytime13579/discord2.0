import asyncio
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from typing import cast
from uuid import UUID

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from ..core.config import get_settings
from ..core import dependencies
from ..services import browser_auth
from ..services.live_updates import LiveUpdates, Subscription, account_topic, device_topic

router = APIRouter()
HEARTBEAT_SECONDS = 15


@dataclass(frozen=True)
class LiveIdentity:
    device_id: str
    account_id: UUID
    expires_at: datetime


def identity(token: str | None) -> LiveIdentity | None:
    with dependencies.get_session_factory()() as db:
        session = browser_auth.find_session(db, token)
        if session is None or session.device_id is None:
            return None
        return LiveIdentity(session.device_id, session.account_id, session.expires_at)


async def deliver(
    websocket: WebSocket, token: str | None, current: LiveIdentity, subscription: Subscription,
) -> None:
    # Connecting always triggers reconciliation, including after a listener interruption.
    await websocket.send_text("sync")
    while True:
        remaining = (current.expires_at - browser_auth.now()).total_seconds()
        timeout = max(0, min(HEARTBEAT_SECONDS, remaining))
        changed = False
        try:
            _ = await asyncio.wait_for(subscription.changed.wait(), timeout)
        except TimeoutError:
            pass
        else:
            subscription.changed.clear()
            changed = True
        if subscription.interrupted:
            await websocket.close(code=1012)
            return
        verified = await run_in_threadpool(identity, token)
        if verified is None or (verified.device_id, verified.account_id) != (current.device_id, current.account_id):
            await websocket.close(code=1008)
            return
        current = verified
        await websocket.send_text("sync" if changed else "heartbeat")


@router.websocket("/browser/live")
async def browser_live(websocket: WebSocket) -> None:
    origin = get_settings().browser_origin
    if origin is None or websocket.headers.get("origin") != origin:
        await websocket.close(code=1008)
        return
    token = websocket.cookies.get(browser_auth.COOKIE)
    hub = cast(object, getattr(websocket.state, "live_updates", None))
    if not isinstance(hub, LiveUpdates):
        await websocket.close(code=1013)
        return
    try:
        current = await run_in_threadpool(identity, token)
        if current is None:
            await websocket.close(code=1008)
            return
        async with hub.subscribe(device_topic(current.device_id), account_topic(current.account_id)) as subscription:
            # Authentication can change while the database listener is coming up.
            if await run_in_threadpool(identity, token) != current:
                await websocket.close(code=1008)
                return
            await websocket.accept()
            sender = asyncio.create_task(deliver(websocket, token, current, subscription))
            receiver = asyncio.create_task(websocket.receive())
            try:
                done, _ = await asyncio.wait((sender, receiver), return_when=asyncio.FIRST_COMPLETED)
                if sender in done:
                    await sender
                elif (await receiver)["type"] != "websocket.disconnect":
                    # Subscriptions are derived from authenticated state. Browsers send no frames.
                    _ = sender.cancel()
                    with suppress(asyncio.CancelledError):
                        await sender
                    await websocket.close(code=1008)
            finally:
                for task in (sender, receiver):
                    _ = task.cancel()
                _ = await asyncio.gather(sender, receiver, return_exceptions=True)
    except (TimeoutError, SQLAlchemyError):
        await websocket.close(code=1013)
    except WebSocketDisconnect:
        pass
