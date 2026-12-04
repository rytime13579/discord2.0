from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Response

from ..schemas.people import (
    DiscoveryResult, FriendRequestCreate, FriendRequestDecision, FriendRequestInbox, FriendView,
)
from ..services import browser_auth, people
from .browser_auth import BrowserRoute, Cookie
from .groups import Database

router = APIRouter(prefix="/browser", tags=["People"], route_class=BrowserRoute)


@router.get("/discover", responses={401: {}, 422: {}})
def discover(q: Annotated[str, Query(max_length=128)], db: Database, token: Cookie) -> list[DiscoveryResult]:
    with db.begin():
        session = browser_auth.require_session(db, token)
        return people.discover(db, session.account_id, q)


@router.get("/friends", responses={401: {}})
def friends(db: Database, token: Cookie) -> list[FriendView]:
    with db.begin():
        session = browser_auth.require_session(db, token)
        return people.friends(db, session.account_id, session.device_id)


@router.get("/friend-requests", responses={401: {}})
def friend_requests(db: Database, token: Cookie) -> FriendRequestInbox:
    with db.begin():
        session = browser_auth.require_session(db, token)
        return people.inbox(db, session.account_id)


@router.post("/friend-requests", responses={401: {}, 403: {}, 404: {}, 422: {}})
def send_request(data: FriendRequestCreate, db: Database, token: Cookie) -> DiscoveryResult:
    with db.begin():
        session = browser_auth.require_session(db, token)
        return people.send(db, session.account_id, data.recipient_id)


@router.put("/friend-requests/{request_id}/decision", status_code=204,
            responses={401: {}, 403: {}, 404: {}, 409: {}, 422: {}})
def decide_request(request_id: UUID, data: FriendRequestDecision, db: Database, token: Cookie) -> Response:
    with db.begin():
        session = browser_auth.require_session(db, token)
        people.decide(db, session.account_id, request_id, accept=data.decision == "accept")
    return Response(status_code=204)
