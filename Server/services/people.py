import re
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import and_, case, or_, select
from sqlalchemy.orm import InstrumentedAttribute, Session
from sqlalchemy.sql.elements import ColumnElement

from ..models import BrowserAccount, FriendRequest, Friendship
from ..models.friendship import friend_account_id
from ..schemas.browser_identity import normalize_username
from ..schemas.people import AccountView, DiscoveryResult, FriendRequestInbox, FriendView, PendingFriendRequest, Relationship
from . import browser_presence, invitation
from .browser_auth import now
from .live_updates import account_topic, notify


def _pending_pair(account_id: UUID, other: UUID | InstrumentedAttribute[UUID]) -> ColumnElement[bool]:
    return and_(
        FriendRequest.status == "pending",
        or_(
            and_(FriendRequest.sender_id == account_id, FriendRequest.recipient_id == other),
            and_(FriendRequest.recipient_id == account_id, FriendRequest.sender_id == other),
        ),
    )


def _discovery(account: BrowserAccount, relationship: Relationship) -> DiscoveryResult:
    return DiscoveryResult(account_id=account.account_id, username=account.username, relationship=relationship)


def discover(db: Session, account_id: UUID, query: str) -> list[DiscoveryResult]:
    username = normalize_username(query).removeprefix("@")
    if not re.fullmatch(r"[a-z0-9_-]{1,32}", username):
        raise HTTPException(422, "Enter a username or part of one")
    rows = db.execute(
        select(
            BrowserAccount,
            Friendship.account_low.is_not(None),
            FriendRequest.sender_id == account_id,
            FriendRequest.recipient_id == account_id,
        )
        .outerjoin(FriendRequest, _pending_pair(account_id, BrowserAccount.account_id))
        .outerjoin(Friendship, friend_account_id(account_id) == BrowserAccount.account_id)
        .where(BrowserAccount.account_id != account_id, BrowserAccount.username.contains(username, autoescape=True))
        .order_by((BrowserAccount.username != username), BrowserAccount.username).limit(25)
    ).tuples()
    return [
        _discovery(account, "friend" if friend else "sent" if sent else "incoming" if incoming else "none")
        for account, friend, sent, incoming in rows
    ]


def friends(db: Session, account_id: UUID, device_id: str | None) -> list[FriendView]:
    accounts = list(db.scalars(
        select(BrowserAccount).join(Friendship, friend_account_id(account_id) == BrowserAccount.account_id)
        .order_by(BrowserAccount.username)
    ))
    ids = [account.account_id for account in accounts]
    at = now()
    online: set[UUID] = browser_presence.online_accounts(db, ids, at) if ids else set()
    eligible = invitation.friend_invitable_groups(db, device_id, ids, at) if device_id and ids else {}
    return [FriendView(account_id=account.account_id, username=account.username, online=account.account_id in online,
                       invitable_group_ids=eligible.get(account.account_id, [])) for account in accounts]


def inbox(db: Session, account_id: UUID) -> FriendRequestInbox:
    other = case(
        (FriendRequest.sender_id == account_id, FriendRequest.recipient_id),
        else_=FriendRequest.sender_id,
    )
    rows = db.execute(
        select(FriendRequest, BrowserAccount).join(BrowserAccount, BrowserAccount.account_id == other)
        .where(or_(FriendRequest.sender_id == account_id,
                   and_(FriendRequest.recipient_id == account_id, FriendRequest.status == "pending")))
        .order_by(FriendRequest.created_at.desc(), FriendRequest.request_id)
    ).tuples()
    result = FriendRequestInbox(incoming=[], sent=[])
    for request, account in rows:
        item = PendingFriendRequest.model_validate({
            "request_id": request.request_id, "created_at": request.created_at, "status": request.status,
            "account": AccountView(account_id=account.account_id, username=account.username),
        })
        (result.sent if request.sender_id == account_id else result.incoming).append(item)
    return result


def _lock_pair(db: Session, first: UUID, second: UUID) -> dict[UUID, BrowserAccount]:
    # Send and decide take the same account locks in UUID order before reading relationship state.
    # PostgreSQL FOR NO KEY UPDATE also permits unrelated foreign key checks.
    accounts = db.scalars(
        select(BrowserAccount).where(BrowserAccount.account_id.in_((first, second)))
        .order_by(BrowserAccount.account_id).with_for_update(key_share=True)
    )
    return {account.account_id: account for account in accounts}


def send(db: Session, sender: UUID, recipient: UUID) -> DiscoveryResult:
    if sender == recipient:
        raise HTTPException(404, "Account unavailable")
    account = _lock_pair(db, sender, recipient).get(recipient)
    if account is None:
        raise HTTPException(404, "Account unavailable")
    if db.get(Friendship, (min(sender, recipient), max(sender, recipient))) is not None:
        return _discovery(account, "friend")
    pending = db.scalar(select(FriendRequest).where(_pending_pair(sender, recipient)))
    if pending is not None:
        return _discovery(account, "sent" if pending.sender_id == sender else "incoming")
    db.add(FriendRequest(request_id=uuid4(), sender_id=sender, recipient_id=recipient, status="pending", created_at=now()))
    notify(db, (account_topic(sender), account_topic(recipient)))
    return _discovery(account, "sent")


def decide(db: Session, recipient: UUID, request_id: UUID, *, accept: bool) -> None:
    sender = db.scalar(
        select(FriendRequest.sender_id).where(
            FriendRequest.request_id == request_id, FriendRequest.recipient_id == recipient,
        )
    )
    if sender is None:
        raise HTTPException(404, "Friend request unavailable")
    _ = _lock_pair(db, sender, recipient)
    request = db.get_one(FriendRequest, request_id)
    decision = "accepted" if accept else "declined"
    if request.status == decision:
        return
    if request.status != "pending":
        raise HTTPException(409, "Friend request already decided")
    request.status = decision
    if accept:
        db.add(Friendship(account_low=min(sender, recipient), account_high=max(sender, recipient)))
    notify(db, (account_topic(sender), account_topic(recipient)))
