from uuid import UUID

from fastapi import APIRouter, HTTPException

from ..schemas.history_pairing import PairingRequest, PairingView
from ..services import history_pairing
from .browser_auth import BrowserRoute, Cookie
from .groups import Database

router = APIRouter(prefix="/browser/history-pairing", tags=["History pairing"], route_class=BrowserRoute)


@router.post("", status_code=201, responses={401: {"description": "Browser session unavailable"},
                                            403: {"description": "Enrolled browser required"}})
def create_pairing(data: PairingRequest, db: Database, token: Cookie) -> PairingView:
    with db.begin():
        return history_pairing.create(db, token, data.public_key)


@router.get("/{pairing_id}", responses={401: {"description": "Browser session unavailable"},
                                       404: {"description": "Pairing request unavailable"}})
def inspect_pairing(pairing_id: UUID, db: Database, token: Cookie) -> PairingView:
    with db.begin():
        result = history_pairing.inspect(db, token, pairing_id)
        if result is None:
            raise HTTPException(404, "Pairing request unavailable")
        return result
