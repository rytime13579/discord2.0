from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import BrowserAccount, HistoryBackup, HistoryEntry
from ..schemas.personal_history import HistoryBackupUpdate, HistoryBackupView, HistoryEntryUpload, HistoryEntryView
from ..services import browser_auth
from ..services.delivery_retention import lock_revocation
from ..services.live_updates import account_topic, notify
from .browser_auth import BrowserRoute, Cookie
from .groups import Database

router = APIRouter(
    prefix="/browser/history/{username}", tags=["Personal history"], route_class=BrowserRoute,
    responses={401: {"description": "Browser session unavailable"}, 403: {"description": "Account or device unavailable"}},
)


def account_for(db: Session, token: str | None, username: str, *, write: bool = False) -> BrowserAccount:
    lock_revocation(db)
    session = browser_auth.require_session(db, token)
    account = db.get_one(BrowserAccount, session.account_id, with_for_update=write)
    if session.device_id is None or account.username != username:
        raise HTTPException(403, "Encrypted history is unavailable for this account")
    return account


@router.get("/backup", responses={404: {"description": "No history key backup"}})
def read_backup(username: str, db: Database, token: Cookie) -> HistoryBackupView:
    with db.begin():
        account = account_for(db, token, username)
        backup = db.get(HistoryBackup, account.account_id)
        if backup is None:
            raise HTTPException(404, "No history key backup")
        return HistoryBackupView.model_validate(backup, from_attributes=True)


@router.put("/backup", responses={409: {"description": "History key backup changed"}})
def write_backup(username: str, data: HistoryBackupUpdate, db: Database, token: Cookie) -> HistoryBackupView:
    with db.begin():
        account = account_for(db, token, username, write=True)
        backup = db.get(HistoryBackup, account.account_id)
        version = backup.version if backup is not None else 0
        if data.expected_version != version:
            raise HTTPException(409, "History key backup changed")
        if backup is None:
            backup = HistoryBackup(account_id=account.account_id, version=1, salt=data.salt, ciphertext=data.ciphertext)
            db.add(backup)
        else:
            if data.salt != backup.salt:
                raise HTTPException(422, "The backup salt cannot change during key rotation")
            backup.version += 1
            backup.ciphertext = data.ciphertext
        notify(db, [account_topic(account.account_id)])
        return HistoryBackupView.model_validate(backup, from_attributes=True)


@router.get("/entries")
def list_entries(
    username: str, db: Database, token: Cookie,
    after: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
) -> list[HistoryEntryView]:
    with db.begin():
        account = account_for(db, token, username)
        entries = db.scalars(select(HistoryEntry).where(
            HistoryEntry.account_id == account.account_id, HistoryEntry.sequence > after,
        ).order_by(HistoryEntry.sequence).limit(100))
        return [HistoryEntryView.model_validate(entry, from_attributes=True) for entry in entries]


@router.put("/entries/{message_id}", status_code=204, responses={409: {"description": "History key is not backed up"}})
def store_entry(
    username: str, message_id: Annotated[str, Path(pattern=r"^[a-f0-9]{64}$")],
    data: HistoryEntryUpload, db: Database, token: Cookie,
) -> Response:
    with db.begin():
        account = account_for(db, token, username, write=True)
        if db.get(HistoryEntry, (account.account_id, message_id)) is None:
            backup = db.get(HistoryBackup, account.account_id)
            if backup is None or data.key_version > backup.version:
                raise HTTPException(409, "Back up the history key before uploading entries")
            # The account lock also orders cursor allocation and commit visibility.
            latest = db.scalar(select(HistoryEntry.sequence).where(
                HistoryEntry.account_id == account.account_id,
            ).order_by(HistoryEntry.sequence.desc()).limit(1))
            db.add(HistoryEntry(account_id=account.account_id, message_id=message_id, sequence=(latest or 0) + 1,
                                key_version=data.key_version, ciphertext=data.ciphertext))
            notify(db, [account_topic(account.account_id)])
    return Response(status_code=204)
