from datetime import UTC, datetime, timedelta
from hashlib import scrypt, sha256
from hmac import compare_digest
from secrets import token_bytes, token_urlsafe
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models import BrowserAccount, BrowserDevice, BrowserSession, User
from ..models.api_credential import digest_api_token
from ..schemas.browser_identity import BrowserSessionView, Credentials, DeviceProof, GroupApprovalProof
from ..schemas.public_key_package import encode_binary
from .delivery_retention import lock_revocation, release_revoked_device
from .device_names import record_device_names
from .group_access import cancel_device_joins, is_approved
from .live_updates import account_topic, notify, notify_devices, notify_revocation

COOKIE = "__Host-chat-session"
_DEVICE_LABEL = b"6200 browser device v1\x00"
_APPROVAL_LABEL = b"6200 browser group approval v1\x00"


def now() -> datetime:
    return datetime.now(UTC)


def require_same_origin(request: Request) -> None:
    origin = get_settings().browser_origin
    if origin is None or request.headers.get("Origin") != origin or request.headers.get("X-Chat-CSRF") != "1":
        raise HTTPException(403, "Browser request origin is not allowed")


def _password_hash(password: str, salt: bytes) -> bytes:
    return scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024 * 1024)


def _rotate(session: BrowserSession) -> str:
    token = token_urlsafe(32)
    session.token_digest = digest_api_token(token)
    session.expires_at = now() + timedelta(seconds=get_settings().browser_session_seconds)
    return token


def create_session(db: Session, data: Credentials, previous: str | None, *, register: bool) -> tuple[BrowserSessionView, str]:
    if register and not get_settings().public_signup_enabled:
        raise HTTPException(404, "Public signup is disabled")
    password = data.password.get_secret_value()
    with db.begin():
        if register:
            salt = token_bytes(16)
            account = BrowserAccount(account_id=uuid4(), username=data.username, password_salt=salt,
                                     password_hash=_password_hash(password, salt), group_bootstrap=True)
            db.add(account)
            try:
                db.flush()
            except IntegrityError:
                raise HTTPException(409, "Username is already registered") from None
        else:
            account = db.scalar(select(BrowserAccount).where(BrowserAccount.username == data.username))
            candidate = _password_hash(password, account.password_salt if account is not None else bytes(16))
            if account is None or not compare_digest(candidate, account.password_hash):
                raise HTTPException(401, "Invalid username or password")
        if previous:
            discard_session(db, previous)
        session = BrowserSession(session_id=uuid4(), account_id=account.account_id, device_id=None)
        token = _rotate(session)
        db.add(session)
        return view(session, account.username), token


def find_session(db: Session, token: str | None, *, lock: bool = False) -> BrowserSession | None:
    if get_settings().browser_origin is None or not token:
        return None
    query = select(BrowserSession).where(
        BrowserSession.token_digest == digest_api_token(token), BrowserSession.expires_at > now(),
    )
    session = db.scalar(query.with_for_update() if lock else query)
    if session is not None and session.device_id is not None:
        device = db.get(BrowserDevice, session.device_id)
        if device is None or device.revoked_at is not None:
            return None
    return session


def require_session(db: Session, token: str | None, *, lock: bool = False) -> BrowserSession:
    session = find_session(db, token, lock=lock)
    if session is None:
        raise HTTPException(401, "Browser session expired or invalid")
    return session


def _challenge(session: BrowserSession) -> bytes:
    return sha256(_DEVICE_LABEL + session.token_digest).digest()


def view(session: BrowserSession, username: str) -> BrowserSessionView:
    return BrowserSessionView(account_id=session.account_id, username=username, device_id=session.device_id,
                              device_challenge=encode_binary(_challenge(session)))


def enroll(db: Session, session: BrowserSession, proof: DeviceProof,
           user_agent: str) -> tuple[BrowserSessionView, str | None]:
    key = proof.signing_public_key_b64
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(proof.proof_b64, _DEVICE_LABEL + _challenge(session))
    except (InvalidSignature, ValueError):
        raise HTTPException(403, "Invalid device proof") from None

    account = db.get_one(BrowserAccount, session.account_id, with_for_update=True)
    device = db.scalar(select(BrowserDevice).where(BrowserDevice.signing_public_key == key).with_for_update())
    if device is not None and (device.account_id != session.account_id or device.revoked_at is not None):
        raise HTTPException(403, "Device identity is unavailable")
    if session.device_id is not None:
        if device is None or session.device_id != device.device_id:
            raise HTTPException(409, "Session is already bound to a different device")
        record_device_names(device, user_agent)
        return view(session, account.username), None
    if device is None:
        device_id = "browser-" + uuid4().hex
        db.add(User(user_id=device_id, display_name=account.username, signing_public_key=key, websocket_url=""))
        db.flush()
        device = BrowserDevice(device_id=device_id, account_id=session.account_id, signing_public_key=key,
                               group_approved=account.group_bootstrap)
        account.group_bootstrap = False
        db.add(device)
        try:
            db.flush()
        except IntegrityError:
            raise HTTPException(409, "Device enrollment conflicted. Retry with a new session.") from None
    session.device_id = device.device_id
    record_device_names(device, user_agent)
    token = _rotate(session)
    return view(session, account.username), token


def renew(session: BrowserSession) -> str:
    if session.device_id is None:
        raise HTTPException(403, "Enroll the browser before renewing its session")
    return _rotate(session)


def discard_session(db: Session, token: str) -> None:
    device_id = db.scalar(delete(BrowserSession).where(
        BrowserSession.token_digest == digest_api_token(token),
    ).returning(BrowserSession.device_id))
    if device_id is not None:
        notify_devices(db, device_id)


def revoke(db: Session, account_id: UUID, device_id: str) -> None:
    lock_revocation(db, exclusive=True)
    device = db.get(BrowserDevice, device_id, with_for_update=True)
    if device is None or device.account_id != account_id:
        raise HTTPException(404, "Device unavailable")
    if device.revoked_at is None:
        device.revoked_at = now()
        cancel_device_joins(db, device_id)
        release_revoked_device(db, device_id)
        notify_revocation(db, device_id)


def approve(db: Session, session: BrowserSession, device_id: str, proof: GroupApprovalProof) -> BrowserDevice:
    caller = db.get(BrowserDevice, session.device_id) if session.device_id is not None else None
    if caller is None or not is_approved(caller):
        raise HTTPException(403, "An approved browser on this account is required")
    try:
        message = _APPROVAL_LABEL + _challenge(session) + device_id.encode("utf-8")
        Ed25519PublicKey.from_public_bytes(caller.signing_public_key).verify(proof.proof_b64, message)
    except (InvalidSignature, ValueError):
        raise HTTPException(403, "Invalid device approval proof") from None
    device = db.get(BrowserDevice, device_id, with_for_update=True)
    if device is None or device.account_id != session.account_id or device.revoked_at is not None:
        raise HTTPException(404, "Device unavailable")
    if not device.group_approved:
        device.group_approved = True
        notify(db, (account_topic(session.account_id),))
    return device
