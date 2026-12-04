import asyncio
from datetime import datetime
from typing import cast
from uuid import UUID

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from ..core import dependencies
from ..core.config import get_settings
from ..schemas.history_pairing import PairingEnvelope
from ..services import browser_auth, history_pairing
from ..services.live_updates import LiveUpdates, Subscription

router = APIRouter()


def role(token: str | None, pairing_id: UUID) -> tuple[bool, datetime] | None:
    with dependencies.get_session_factory()() as db, db.begin():
        return history_pairing.role(db, token, pairing_id)


def approve(token: str | None, pairing_id: UUID, envelope: PairingEnvelope) -> bool:
    with dependencies.get_session_factory()() as db, db.begin():
        return history_pairing.approve(db, token, pairing_id, envelope)


def consume(token: str | None, pairing_id: UUID) -> tuple[bool, PairingEnvelope | None]:
    with dependencies.get_session_factory()() as db, db.begin():
        return history_pairing.consume(db, token, pairing_id)


async def relay_to_requester(
    websocket: WebSocket, token: str | None, pairing_id: UUID, deadline: datetime, subscription: Subscription,
) -> None:
    while True:
        remaining = (deadline - browser_auth.now()).total_seconds()
        if remaining <= 0 or subscription.interrupted:
            await websocket.close(code=1008 if remaining <= 0 else 1012)
            return
        available, envelope = await run_in_threadpool(consume, token, pairing_id)
        if not available:
            await websocket.close(code=1008)
            return
        if envelope is not None:
            await websocket.send_text(envelope.model_dump_json())
            await websocket.close()
            return
        try:
            _ = await asyncio.wait_for(subscription.changed.wait(), min(remaining, 2))
        except TimeoutError:
            pass
        subscription.changed.clear()


async def receive_approval(websocket: WebSocket, token: str | None, pairing_id: UUID, deadline: datetime) -> None:
    remaining = max(0, (deadline - browser_auth.now()).total_seconds())
    message = await asyncio.wait_for(websocket.receive(), remaining)
    if message["type"] == "websocket.disconnect":
        return
    body = message.get("text")
    if not isinstance(body, str) or len(body) > 1_024:
        await websocket.close(code=1008)
        return
    try:
        envelope = PairingEnvelope.model_validate_json(body)
    except ValidationError:
        await websocket.close(code=1008)
        return
    if not await run_in_threadpool(approve, token, pairing_id, envelope):
        await websocket.close(code=1008)
        return
    await websocket.send_text("approved")
    await websocket.close()


@router.websocket("/browser/history-pairing/{pairing_id}/relay")
async def pairing_relay(websocket: WebSocket, pairing_id: UUID) -> None:
    origin = get_settings().browser_origin
    if origin is None or websocket.headers.get("origin") != origin:
        await websocket.close(code=1008)
        return
    token = websocket.cookies.get(browser_auth.COOKIE)
    hub = cast(object, getattr(websocket.state, "live_updates", None))
    try:
        participant = await run_in_threadpool(role, token, pairing_id)
        if participant is None:
            await websocket.close(code=1008)
            return
        requester, deadline = participant
        if not requester:
            await websocket.accept()
            await receive_approval(websocket, token, pairing_id, deadline)
            return
        if not isinstance(hub, LiveUpdates):
            await websocket.close(code=1013)
            return
        async with hub.subscribe(history_pairing.topic(pairing_id)) as subscription:
            await websocket.accept()
            sender = asyncio.create_task(relay_to_requester(websocket, token, pairing_id, deadline, subscription))
            receiver = asyncio.create_task(websocket.receive())
            try:
                done, _ = await asyncio.wait((sender, receiver), return_when=asyncio.FIRST_COMPLETED)
                if sender in done:
                    await sender
                elif (await receiver)["type"] != "websocket.disconnect":
                    _ = sender.cancel()
                    _ = await asyncio.gather(sender, return_exceptions=True)
                    await websocket.close(code=1008)
            finally:
                for task in (sender, receiver):
                    _ = task.cancel()
                _ = await asyncio.gather(sender, receiver, return_exceptions=True)
    except TimeoutError:
        await websocket.close(code=1008)
    except SQLAlchemyError:
        await websocket.close(code=1013)
    except WebSocketDisconnect:
        pass
