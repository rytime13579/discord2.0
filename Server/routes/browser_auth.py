from collections.abc import Callable, Coroutine
from typing import Annotated, override

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from ..core.config import get_settings
from ..core.dependencies import browser_cookie
from ..models import BrowserAccount, BrowserDevice
from ..schemas.browser_identity import (
    BrowserAccountView, BrowserDeviceView, BrowserSessionView, Credentials, DeviceLabelUpdate, DeviceProof, GroupApprovalProof,
)
from ..services import browser_auth
from ..services.delivery_retention import lock_revocation
from ..services.device_names import device_view
from ..services.group_access import is_approved
from ..services.live_updates import notify_devices
from .groups import Database
from .registrations import PeerRateLimit

Cookie = Annotated[str | None, Depends(browser_cookie)]
login_limit = PeerRateLimit(attempts=12)
signup_limit = PeerRateLimit(attempts=8)


class BrowserRoute(APIRoute):
    @override
    def get_route_handler(self) -> Callable[[Request], Coroutine[object, object, Response]]:
        handler = super().get_route_handler()

        async def guarded(request: Request) -> Response:
            try:
                if request.method != "GET":
                    browser_auth.require_same_origin(request)
                if self.path.endswith(("/signin", "/signup")):
                    limiter = login_limit if self.path.endswith("/signin") else signup_limit
                    if not limiter.allow(request.client.host if request.client else "unknown"):
                        raise HTTPException(429, "Too many authentication requests", headers={"Retry-After": "60"})
                response = await handler(request)
            except RequestValidationError:
                # Validation errors must never echo passwords or proof inputs.
                raise HTTPException(422, "Invalid browser request", headers={"Cache-Control": "no-store"}) from None
            except HTTPException as error:
                error.headers = {**(error.headers or {}), "Cache-Control": "no-store"}
                raise
            except SQLAlchemyError:
                raise HTTPException(503, "Browser authentication temporarily unavailable") from None
            response.headers["Cache-Control"] = "no-store"
            return response

        return guarded


router = APIRouter(prefix="/browser", tags=["Browser"], route_class=BrowserRoute)


def _set_cookie(response: Response, token: str) -> None:
    response.set_cookie(browser_auth.COOKIE, token, max_age=get_settings().browser_session_seconds,
                        secure=True, httponly=True, samesite="strict")


def _clear_cookie(response: Response) -> None:
    response.delete_cookie(browser_auth.COOKIE, secure=True, httponly=True, samesite="strict")


@router.post("/signup", status_code=201)
def signup(data: Credentials, db: Database, request: Request, response: Response) -> BrowserSessionView:
    result, token = browser_auth.create_session(db, data, request.cookies.get(browser_auth.COOKIE), register=True)
    _set_cookie(response, token)
    return result


@router.post("/signin")
def signin(data: Credentials, db: Database, request: Request, response: Response) -> BrowserSessionView:
    result, token = browser_auth.create_session(db, data, request.cookies.get(browser_auth.COOKIE), register=False)
    _set_cookie(response, token)
    return result


@router.get("/session")
def session_view(db: Database, token: Cookie) -> BrowserSessionView:
    with db.begin():
        session = browser_auth.require_session(db, token)
        return browser_auth.view(session, db.get_one(BrowserAccount, session.account_id).username)


@router.post("/device")
def bind_device(proof: DeviceProof, db: Database, token: Cookie, request: Request, response: Response) -> BrowserSessionView:
    with db.begin():
        lock_revocation(db)
        session = browser_auth.require_session(db, token, lock=True)
        result, replacement = browser_auth.enroll(db, session, proof, request.headers.get("User-Agent", ""))
    if replacement is not None:
        _set_cookie(response, replacement)
    return result


@router.post("/session/renew")
def renew_session(db: Database, token: Cookie, response: Response) -> BrowserSessionView:
    with db.begin():
        session = browser_auth.require_session(db, token, lock=True)
        replacement = browser_auth.renew(session)
        if session.device_id is not None:
            notify_devices(db, session.device_id)
        result = browser_auth.view(session, db.get_one(BrowserAccount, session.account_id).username)
    _set_cookie(response, replacement)
    return result


@router.post("/signout", status_code=204)
def signout(db: Database, token: Cookie) -> Response:
    if token:
        with db.begin():
            browser_auth.discard_session(db, token)
    response = Response(status_code=204)
    _clear_cookie(response)
    return response


@router.get("/devices")
def devices(db: Database, token: Cookie) -> list[BrowserDeviceView]:
    with db.begin():
        session = browser_auth.require_session(db, token)
        rows = db.scalars(select(BrowserDevice).where(BrowserDevice.account_id == session.account_id)
                          .order_by(BrowserDevice.device_id))
        return [device_view(device) for device in rows]


@router.patch("/devices/{device_id}", responses={401: {}, 403: {}, 404: {}})
def label_device(device_id: str, data: DeviceLabelUpdate, db: Database, token: Cookie) -> BrowserDeviceView:
    with db.begin():
        session = browser_auth.require_session(db, token, lock=True)
        if session.device_id is None:
            raise HTTPException(403, "Enroll the browser before naming a device")
        device = db.get(BrowserDevice, device_id, with_for_update=True, populate_existing=True)
        if device is None or device.account_id != session.account_id or device.revoked_at is not None:
            raise HTTPException(404, "Device unavailable")
        device.label = data.label or None
        return device_view(device)


@router.get("/accounts")
def accounts(db: Database, token: Cookie) -> list[BrowserAccountView]:
    with db.begin():
        session = browser_auth.require_session(db, token)
        if session.device_id is None:
            raise HTTPException(403, "Enroll the browser before looking up invitees")
        accounts = db.scalars(select(BrowserAccount).order_by(BrowserAccount.username))
        return [BrowserAccountView(account_id=account.account_id, username=account.username) for account in accounts]


@router.put("/devices/{device_id}/group-approval")
def approve_device(device_id: str, proof: GroupApprovalProof, db: Database, token: Cookie) -> BrowserDeviceView:
    """Approve a browser using the current device's signature over the session challenge and the target device ID."""
    with db.begin():
        lock_revocation(db, exclusive=True)
        session = browser_auth.require_session(db, token, lock=True)
        return device_view(browser_auth.approve(db, session, device_id, proof))


@router.delete("/devices/{device_id}", status_code=204)
def revoke_device(device_id: str, db: Database, token: Cookie) -> Response:
    with db.begin():
        lock_revocation(db, exclusive=True)
        session = browser_auth.require_session(db, token, lock=True)
        if session.device_id is None:
            raise HTTPException(403, "Enroll the browser before revoking a device")
        if session.device_id != device_id and not is_approved(db.get(BrowserDevice, session.device_id)):
            raise HTTPException(403, "An approved browser is required to revoke another device")
        browser_auth.revoke(db, session.account_id, device_id)
        current = session.device_id == device_id
    response = Response(status_code=204)
    if current:
        _clear_cookie(response)
    return response
