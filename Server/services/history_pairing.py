"""Authorize pairing transitions and store only the temporary encrypted envelope."""

from datetime import datetime, timedelta
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import delete
from sqlalchemy.orm import Session

from ..models import BrowserAccount, BrowserDevice, BrowserSession, HistoryPairing
from ..schemas.history_pairing import PairingEnvelope, PairingView
from . import browser_auth
from .delivery_retention import lock_revocation
from .live_updates import notify

LIFETIME = timedelta(minutes=2)


def topic(pairing_id: UUID) -> str:
    return f"history-pairing:{pairing_id}"


def create(db: Session, token: str | None, public_key: bytes) -> PairingView:
    lock_revocation(db)
    session = browser_auth.require_session(db, token)
    device_id = session.device_id
    if device_id is None:
        raise HTTPException(403, "Enroll the browser before requesting history pairing")
    _ = db.get_one(BrowserAccount, session.account_id, with_for_update=True)
    now = browser_auth.now()
    _ = db.execute(delete(HistoryPairing).where(
        HistoryPairing.account_id == session.account_id,
        (HistoryPairing.expires_at <= now) | (HistoryPairing.requester_id == device_id),
    ))
    pairing = HistoryPairing(pairing_id=uuid4(), account_id=session.account_id, requester_id=device_id,
                             requester_session=session.session_id, expires_at=min(now + LIFETIME, session.expires_at),
                             public_key=public_key)
    db.add(pairing)
    return PairingView.model_validate(pairing, from_attributes=True)


def active_session(db: Session, session_id: UUID) -> BrowserSession | None:
    session = db.get(BrowserSession, session_id)
    if session is None or session.expires_at <= browser_auth.now() or session.device_id is None:
        return None
    device = db.get(BrowserDevice, session.device_id)
    if device is None or device.revoked_at is not None:
        return None
    return session


def matching_request(
    db: Session, token: str | None, pairing_id: UUID, *, write: bool = False,
) -> tuple[HistoryPairing, BrowserSession] | None:
    lock_revocation(db)
    session = browser_auth.find_session(db, token)
    if session is None or session.device_id is None:
        return None
    pairing = db.get(HistoryPairing, pairing_id, with_for_update=write)
    if pairing is None or pairing.account_id != session.account_id or pairing.expires_at <= browser_auth.now():
        return None
    requester = active_session(db, pairing.requester_session)
    if requester is None or requester.device_id != pairing.requester_id:
        return None
    return pairing, session


def inspect(db: Session, token: str | None, pairing_id: UUID) -> PairingView | None:
    _ = browser_auth.require_session(db, token)
    match = matching_request(db, token, pairing_id)
    if match is None:
        return None
    pairing, session = match
    if session.device_id == pairing.requester_id or pairing.approver_session is not None:
        return None
    return PairingView.model_validate(pairing, from_attributes=True)


def role(db: Session, token: str | None, pairing_id: UUID) -> tuple[bool, datetime] | None:
    match = matching_request(db, token, pairing_id)
    if match is None:
        return None
    pairing, session = match
    if session.session_id == pairing.requester_session:
        return True, pairing.expires_at
    if session.device_id == pairing.requester_id or pairing.approver_session is not None:
        return None
    return False, pairing.expires_at


def approve(db: Session, token: str | None, pairing_id: UUID, envelope: PairingEnvelope) -> bool:
    match = matching_request(db, token, pairing_id, write=True)
    if match is None:
        return False
    pairing, session = match
    if session.device_id == pairing.requester_id or pairing.approver_session is not None:
        return False
    pairing.approver_session = session.session_id
    pairing.response_key = envelope.public_key
    pairing.ciphertext = envelope.ciphertext
    notify(db, [topic(pairing_id)])
    return True


def consume(db: Session, token: str | None, pairing_id: UUID) -> tuple[bool, PairingEnvelope | None]:
    match = matching_request(db, token, pairing_id, write=True)
    if match is None:
        return False, None
    pairing, session = match
    if session.session_id != pairing.requester_session:
        return False, None
    if pairing.approver_session is None:
        return True, None
    approver = active_session(db, pairing.approver_session)
    if approver is None or approver.account_id != pairing.account_id or approver.device_id == pairing.requester_id:
        db.delete(pairing)
        return False, None
    assert pairing.response_key is not None and pairing.ciphertext is not None
    envelope = PairingEnvelope(public_key=pairing.response_key, ciphertext=pairing.ciphertext)
    db.delete(pairing)
    return True, envelope
