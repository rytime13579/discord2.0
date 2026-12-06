from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import and_, func, or_, select, true, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql.elements import ColumnElement

from ..models import BrowserAccount, BrowserDevice, ChatGroup, EpochMember, Friendship, GroupAccountMember, GroupEpoch, GroupInvitation, KeyPackage, User
from ..schemas.invitation_claim_response import InvitationClaimResponse
from ..schemas.invitation_create_request import InvitationCreateRequest
from ..schemas.invitation_decision_request import InvitationDecisionRequest
from ..schemas.invitation_response import InvitationDirection, InvitationResponse, InvitationStatus
from ..schemas.public_key_package import PublicKeyPackagePayload, encode_binary
from .delivery_retention import device_is_revoked, lock_revocation
from .directory import verify_package
from .group_access import device_allowed
from .groups import Conflict, Forbidden, authorized_device, current_epoch, may_complete_invitation
from .live_updates import account_topic, device_topic, notify, notify_group

INVITATION_LIFETIME = timedelta(hours=24)
CREATE_LIMIT = 20
CREATE_WINDOW = timedelta(minutes=1)
EXPIRABLE = ("pending", "accepted")
ACTIVE = (*EXPIRABLE, "claimed")


class Unavailable(Exception):
    pass


class CreationLimit(Exception):
    pass


def as_utc(timestamp: datetime) -> datetime:
    # SQLite's offline fixtures return naive UTC timestamps.
    return timestamp.replace(tzinfo=UTC) if timestamp.tzinfo is None else timestamp.astimezone(UTC)


def record(db: Session, row: GroupInvitation, group: ChatGroup) -> InvitationResponse:
    equal_member = group.policy == "equal-member"
    return InvitationResponse.model_validate({
        "invitation_id": row.invitation_id, "group_id": row.group_id, "group_name": group.group_name,
        "inviter_user_id": row.inviter_user_id, "invitee_user_id": row.invitee_user_id,
        "inviter_account_id": row.inviter_account_id, "invitee_account_id": row.invitee_account_id,
        "inviter_username": db.get_one(BrowserAccount, row.inviter_account_id).username if row.inviter_account_id else None,
        "invitee_username": db.get_one(BrowserAccount, row.invitee_account_id).username if row.invitee_account_id else None,
        "policy": "equal-member" if equal_member else None,
        "inviter_signing_public_key_b64": (
            encode_binary(db.get_one(User, row.inviter_user_id).signing_public_key) if equal_member else None
        ),
        "status": row.status, "created_at": as_utc(row.created_at),
        "expires_at": as_utc(row.expires_at), "joined_epoch": row.joined_epoch,
    })


def expires_before(now: datetime) -> ColumnElement[bool]:
    return and_(GroupInvitation.expires_at <= now, or_(
        GroupInvitation.status == "pending",
        and_(GroupInvitation.status == "accepted", GroupInvitation.invitee_account_id.is_(None)),
    ))


def expire_matching(db: Session, scope: ColumnElement[bool], now: datetime) -> None:
    _ = db.execute(
        update(GroupInvitation)
        .where(scope, expires_before(now))
        .values(status="expired")
    )


def account_for(db: Session, caller: str) -> UUID | None:
    lock_revocation(db)
    device = db.get(BrowserDevice, caller)
    if device is None:
        return None
    if device.revoked_at is not None:
        raise Forbidden("A revoked device cannot use invitations")
    return device.account_id


def is_member(db: Session, group_id: str, caller: str) -> bool:
    return db.get(EpochMember, (group_id, current_epoch(db, group_id), caller)) is not None


def require_inviter(db: Session, group: ChatGroup, caller: str) -> None:
    if not authorized_device(db, group, caller) or not is_member(db, group.group_id, caller):
        raise Forbidden("An active group device is required to manage invitations")
    if group.policy != "equal-member" and group.founder_user_id != caller:
        raise Forbidden("Only the founder can manage invitations for this group")


def friend_invitable_groups(db: Session, caller: str, accounts: list[UUID], now: datetime) -> dict[UUID, list[str]]:
    if not device_allowed(db, caller):
        return {}
    latest = select(GroupEpoch.group_id, func.max(GroupEpoch.epoch).label("epoch")).group_by(GroupEpoch.group_id).subquery()
    current_members = and_(EpochMember.group_id == latest.c.group_id, EpochMember.epoch == latest.c.epoch)
    groups = list(db.scalars(select(ChatGroup.group_id).join(latest, latest.c.group_id == ChatGroup.group_id)
                            .join(EpochMember, current_members)
                            .where(ChatGroup.policy == "equal-member", EpochMember.user_id == caller)
                            .order_by(ChatGroup.group_name, ChatGroup.group_id)))
    if not groups or not accounts:
        return {}
    members = db.execute(select(GroupAccountMember.account_id, GroupAccountMember.group_id).where(
        GroupAccountMember.account_id.in_(accounts), GroupAccountMember.group_id.in_(groups),
    )).tuples()
    blocked: dict[UUID, set[str]] = {account: set() for account in accounts}
    for account, group in members:
        blocked[account].add(group)

    issuer = aliased(BrowserDevice)
    invitee = aliased(BrowserDevice)
    target_account = func.coalesce(GroupInvitation.invitee_account_id, invitee.account_id)
    active = db.execute(
        select(target_account, GroupInvitation.group_id)
        .join(latest, latest.c.group_id == GroupInvitation.group_id)
        .outerjoin(EpochMember, current_members & (EpochMember.user_id == GroupInvitation.inviter_user_id))
        .outerjoin(issuer, issuer.device_id == GroupInvitation.inviter_user_id)
        .outerjoin(invitee, invitee.device_id == GroupInvitation.invitee_user_id)
        .where(target_account.in_(accounts), GroupInvitation.group_id.in_(groups),
               GroupInvitation.status.in_(ACTIVE), ~expires_before(now), invitee.revoked_at.is_(None),
               or_(and_(GroupInvitation.status != "pending", GroupInvitation.invitee_account_id.is_not(None)),
                   and_(issuer.revoked_at.is_(None), EpochMember.user_id.is_not(None))))
    ).tuples()
    for account, group in active:
        blocked[account].add(group)
    return {account: [group for group in groups if group not in excluded] for account, excluded in blocked.items()}


def notify_parties(db: Session, row: GroupInvitation) -> None:
    topics = [device_topic(row.inviter_user_id)]
    if row.invitee_user_id is not None:
        topics.append(device_topic(row.invitee_user_id))
    topics.extend(account_topic(account) for account in (row.invitee_account_id, row.inviter_account_id)
                  if account is not None)
    notify(db, topics)


def create(
    db: Session, group_id: str, caller: str, data: InvitationCreateRequest, *, browser_origin: bool,
) -> tuple[InvitationResponse, bool]:
    with db.begin():
        caller_account = account_for(db, caller)
        group = db.get(ChatGroup, group_id, with_for_update=True)
        if group is None:
            raise Unavailable("Group or invitee unavailable")
        require_inviter(db, group, caller)
        invitee, invitee_account = data.invitee_user_id, data.invitee_account_id
        if browser_origin and group.policy == "equal-member" and invitee is not None:
            if db.get(User, invitee) is None or device_is_revoked(db, invitee):
                raise Unavailable("Group or invitee unavailable")
            device = db.get(BrowserDevice, invitee)
            if device is None:
                raise Forbidden("Only accepted friends can be invited to this group")
            invitee, invitee_account = None, device.account_id
        if invitee_account is not None:
            if caller_account is None or group.policy != "equal-member":
                raise Forbidden("Account invitations require an enrolled browser in an equal-member group")
            if db.get(BrowserAccount, invitee_account) is None:
                raise Unavailable("Group or invitee unavailable")
            if caller_account == invitee_account or db.get(Friendship, tuple(sorted((caller_account, invitee_account)))) is None:
                raise Forbidden("Only accepted friends can be invited to this group")
            if db.get(GroupAccountMember, (group_id, invitee_account)) is not None:
                raise Conflict("This account already belongs to the group")
            target = or_(GroupInvitation.invitee_account_id == invitee_account, GroupInvitation.invitee_user_id.in_(
                select(BrowserDevice.device_id).where(BrowserDevice.account_id == invitee_account),
            ))
        else:
            if invitee is None or db.get(User, invitee) is None or device_is_revoked(db, invitee):
                raise Unavailable("Group or invitee unavailable")
            if group.policy == "equal-member":
                device = db.get(BrowserDevice, invitee)
                if device is not None and db.get(GroupAccountMember, (group_id, device.account_id)) is not None:
                    raise Conflict("This account already belongs to the group")
            if is_member(db, group_id, invitee):
                raise Conflict("Invitee device already belongs to the group")
            target = GroupInvitation.invitee_user_id == invitee

        # Serialize the inviter-wide limit across groups. NO KEY UPDATE permits FK checks.
        if caller_account is not None:
            _ = db.get_one(BrowserAccount, caller_account, with_for_update={"key_share": True})
        else:
            _ = db.get_one(User, caller, with_for_update={"key_share": True})
        scope = (GroupInvitation.group_id == group_id) & target
        now = datetime.now(UTC)
        expire_matching(db, scope, now)
        active = db.scalars(select(GroupInvitation).where(scope, GroupInvitation.status.in_(ACTIVE)))
        existing = None
        for row in active:
            if group.policy == "equal-member" and (
                ((row.status == "pending" or row.invitee_account_id is None)
                 and (device_is_revoked(db, row.inviter_user_id) or not is_member(db, group_id, row.inviter_user_id)))
                or (row.invitee_user_id is not None and device_is_revoked(db, row.invitee_user_id))
            ):
                row.status = "expired"
            else:
                existing = row
        db.flush()
        if existing is not None:
            if existing.inviter_user_id != caller or existing.invitee_account_id != invitee_account:
                raise Conflict("The invitee already has an active invitation")
            return record(db, existing, group), False

        count = db.scalar(select(func.count()).select_from(GroupInvitation).where(
            visible_to(caller, caller_account, "outgoing"),
            GroupInvitation.created_at > now - CREATE_WINDOW,
        ))
        if count is not None and count < CREATE_LIMIT:
            row = GroupInvitation(
                invitation_id=uuid4(), group_id=group_id, inviter_user_id=caller,
                invitee_user_id=invitee, invitee_account_id=invitee_account,
                inviter_account_id=caller_account if invitee_account is not None else None,
                status="pending", created_at=now,
                expires_at=now + INVITATION_LIFETIME,
            )
            db.add(row)
            db.flush()
            notify_parties(db, row)
            return record(db, row, group), True

    # Commit any expiration before returning the rate-limit error.
    raise CreationLimit


def visible_to(caller: str, account: UUID | None, direction: InvitationDirection | None = None) -> ColumnElement[bool]:
    incoming: ColumnElement[bool] = GroupInvitation.invitee_user_id == caller
    outgoing: ColumnElement[bool] = GroupInvitation.inviter_user_id == caller
    if account is not None:
        incoming = or_(incoming, GroupInvitation.invitee_account_id == account)
        outgoing = or_(outgoing, GroupInvitation.inviter_account_id == account)
    if direction == "incoming":
        return incoming
    if direction == "outgoing":
        return outgoing
    return or_(incoming, outgoing)


def enrollment_work(caller: str) -> ColumnElement[bool]:
    latest = select(func.max(GroupEpoch.epoch)).where(
        GroupEpoch.group_id == GroupInvitation.group_id,
    ).correlate(GroupInvitation).scalar_subquery()
    membership = select(EpochMember.user_id).where(
        EpochMember.group_id == GroupInvitation.group_id, EpochMember.epoch == latest,
        EpochMember.user_id == caller,
    ).exists()
    return and_(GroupInvitation.invitee_account_id.is_not(None),
                GroupInvitation.status.in_(("accepted", "claimed")), membership)


def list_for(
    db: Session, caller: str, direction: InvitationDirection | None, status: InvitationStatus | None,
) -> list[InvitationResponse]:
    with db.begin():
        account = account_for(db, caller)
        scope = visible_to(caller, account, direction)
        expire_matching(db, scope, datetime.now(UTC))
        if account is not None and direction is None and device_allowed(db, caller):
            scope = or_(scope, enrollment_work(caller))
        query = select(GroupInvitation).where(scope)
        if status is not None:
            query = query.where(GroupInvitation.status == status)
        rows = db.scalars(query.order_by(GroupInvitation.created_at.desc(), GroupInvitation.invitation_id))
        return [record(db, row, db.get_one(ChatGroup, row.group_id)) for row in rows]


def find_for_update(db: Session, invitation_id: UUID, scope: ColumnElement[bool]) -> GroupInvitation:
    row = db.scalar(
        select(GroupInvitation)
        .where(GroupInvitation.invitation_id == invitation_id, scope)
        .with_for_update()
    )
    if row is None:
        raise Unavailable("Invitation unavailable")
    return row


def lock_group(db: Session, invitation_id: UUID, scope: ColumnElement[bool]) -> ChatGroup:
    group_id = db.scalar(select(GroupInvitation.group_id).where(GroupInvitation.invitation_id == invitation_id, scope))
    if group_id is None:
        raise Unavailable("Invitation unavailable")
    return db.get_one(ChatGroup, group_id, with_for_update=True)


def expire_locked(row: GroupInvitation, now: datetime) -> bool:
    expirable = row.status == "pending" or (row.status == "accepted" and row.invitee_account_id is None)
    if expirable and as_utc(row.expires_at) <= now:
        row.status = "expired"
    return row.status == "expired"


def get(db: Session, invitation_id: UUID, caller: str) -> InvitationResponse:
    with db.begin():
        row = find_for_update(db, invitation_id, visible_to(caller, account_for(db, caller)))
        _ = expire_locked(row, datetime.now(UTC))
        details = record(db, row, db.get_one(ChatGroup, row.group_id))
        if row.invitee_user_id == caller and row.joined_epoch is not None and row.invitee_account_id is not None:
            committer = db.get_one(GroupEpoch, (row.group_id, row.joined_epoch)).committer_user_id
            if committer is not None:
                details.committer_user_id = committer
                details.committer_signing_public_key_b64 = encode_binary(db.get_one(User, committer).signing_public_key)
        return details


def package_for(db: Session, package_id: str | None) -> PublicKeyPackagePayload:
    if package_id is None:
        raise Conflict("Invitation has no approved package")
    return PublicKeyPackagePayload.model_validate(db.get_one(KeyPackage, package_id), from_attributes=True)


def accept(db: Session, row: GroupInvitation, caller: str, package: PublicKeyPackagePayload) -> None:
    if row.status in ("accepted", "claimed", "completed"):
        if row.invitee_user_id == caller and package_for(db, row.package_id) == package:
            return
        raise Conflict("Invitation already has a different decision or package")
    if row.status != "pending":
        raise Conflict("Invitation already has a different decision")
    if device_is_revoked(db, row.inviter_user_id) or not is_member(db, row.group_id, row.inviter_user_id):
        raise Conflict("The invitation issuer is no longer an active group device")
    if is_member(db, row.group_id, caller):
        raise Conflict("This device already belongs to the group")
    if row.invitee_account_id is not None:
        scope = (GroupInvitation.group_id == row.group_id) & (GroupInvitation.invitee_user_id == caller)
        expire_matching(db, scope, datetime.now(UTC))
        if db.scalar(select(GroupInvitation.invitation_id).where(scope, GroupInvitation.status.in_(ACTIVE))) is not None:
            raise Conflict("This device already has an active invitation")
    invitee = db.get_one(User, caller)
    verify_package(invitee.user_id, invitee.signing_public_key, package)
    inserted = db.scalar(insert(KeyPackage).values(
        owner_user_id=invitee.user_id, **package.model_dump(),
    ).on_conflict_do_nothing(index_elements=[KeyPackage.package_id]).returning(KeyPackage.package_id))
    if inserted is None:
        raise Conflict("Acceptance requires a fresh key package")
    row.invitee_user_id = caller
    row.package_id = inserted
    row.status = "accepted"


def decide(
    db: Session, invitation_id: UUID, caller: str, data: InvitationDecisionRequest,
) -> InvitationResponse:
    with db.begin():
        scope = visible_to(caller, account_for(db, caller), "incoming")
        group = lock_group(db, invitation_id, scope)
        row = find_for_update(db, invitation_id, scope)
        if not device_allowed(db, caller):
            raise Forbidden("Group approval is required to decide an invitation")
        if not expire_locked(row, datetime.now(UTC)):
            previous = row.status
            if data.key_package is not None:
                accept(db, row, caller, data.key_package)
            elif row.status in ("pending", "declined"):
                row.status = "declined"
            else:
                raise Conflict("Invitation already has a different decision")
            if row.status != previous:
                notify_parties(db, row)
                if row.status == "accepted" and row.invitee_account_id is not None:
                    notify_group(db, group.group_id, current_epoch(db, group.group_id))
            return record(db, row, group)

    raise Conflict("Invitation expired")


def claim(db: Session, invitation_id: UUID, caller: str) -> InvitationClaimResponse:
    with db.begin():
        _ = account_for(db, caller)
        group = lock_group(db, invitation_id, true())
        row = find_for_update(db, invitation_id, true())
        if not may_complete_invitation(db, group, row, caller):
            raise Unavailable("Invitation unavailable")
        require_inviter(db, group, caller)
        if row.inviter_user_id != caller and row.status not in ("accepted", "claimed", "completed"):
            raise Unavailable("Invitation unavailable")
        now = datetime.now(UTC)
        if not expire_locked(row, now):
            if row.invitee_user_id is not None and not device_allowed(db, row.invitee_user_id):
                raise Conflict("The accepting device is no longer eligible")
            if row.status == "accepted":
                row.status = "claimed"
                row.claimed_at = now
                notify_parties(db, row)
            elif row.status not in ("claimed", "completed"):
                raise Conflict("Invitation has no approved package")
            return InvitationClaimResponse(
                invitation_id=row.invitation_id, key_package=package_for(db, row.package_id),
                invitee_user_id=row.invitee_user_id if row.invitee_account_id is not None else None,
                completed=True if row.invitee_account_id is not None and row.status == "completed" else None,
            )

    raise Conflict("Invitation expired")
