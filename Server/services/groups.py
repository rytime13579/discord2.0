from hashlib import sha256
from uuid import UUID

from sqlalchemy import func, insert, select

from SecurityPY import EPOCH_MESSAGE_LIMIT
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..models import BrowserDevice, ChatGroup, EpochMember, GroupEpoch, GroupInvitation, MembershipDelivery, Message, User
from ..schemas.epoch_roster_update import EpochRosterResponse
from ..schemas.group_registration import GroupResponse
from ..schemas.membership_delivery import MembershipPublication
from .delivery_retention import device_is_revoked, lock_revocation, revoked_members
from .live_updates import notify_devices


class Forbidden(Exception):
    pass


class UnknownGroup(Exception):
    pass


class Conflict(Exception):
    pass


class InvalidRoster(Exception):
    pass


class ArchiveChanged(Exception):
    pass


class RemovalRequired(Exception):
    pass


class PublicationUpgrade(Exception):
    pass


def current_epoch(db: Session, group_id: str) -> int:
    query = select(GroupEpoch.epoch).where(GroupEpoch.group_id == group_id)
    return db.scalars(query.order_by(GroupEpoch.epoch.desc()).limit(1)).one()


def archived_count(db: Session, group_id: str, epoch: int) -> int:
    return db.scalar(select(func.count()).select_from(Message).where(
        Message.group_id == group_id, Message.epoch == epoch,
    )) or 0


def roster(db: Session, group_id: str, epoch: int) -> list[str]:
    query = select(EpochMember.user_id).where(
        EpochMember.group_id == group_id,
        EpochMember.epoch == epoch,
    )
    return sorted(db.scalars(query))


def store_epoch(db: Session, group_id: str, epoch: int, members: list[str]) -> None:
    _ = db.execute(insert(GroupEpoch).values(group_id=group_id, epoch=epoch))
    _ = db.execute(
        insert(EpochMember),
        [
            {"group_id": group_id, "epoch": epoch, "user_id": member}
            for member in members
        ],
    )


def register(db: Session, group_id: str, name: str, founder: str) -> GroupResponse:
    with db.begin():
        if db.get(User, founder) is None:
            raise Forbidden("Register your user before creating a group")

        create = (
            pg_insert(ChatGroup)
            .values(group_id=group_id, group_name=name, founder_user_id=founder)
            .on_conflict_do_nothing(index_elements=[ChatGroup.group_id])
            .returning(ChatGroup.group_id)
        )

        if db.scalar(create) is not None:
            store_epoch(db, group_id, 0, [founder])
            notify_devices(db, founder)
            epoch = 0
        else:
            group = db.get_one(ChatGroup, group_id)
            if group.founder_user_id != founder or group.group_name != name:
                raise Conflict("Group ID already registered with a different founder or name")
            epoch = current_epoch(db, group_id)

        return GroupResponse(
            group_id=group_id,
            group_name=name,
            founder_user_id=founder,
            current_epoch=epoch,
        )


def publish(
    db: Session,
    group_id: str,
    epoch: int,
    caller: str,
    members: list[str],
    invitation_id: UUID | None = None,
    membership: MembershipPublication | None = None,
    previous_message_count: int | None = None,
) -> EpochRosterResponse:
    ordered = sorted(members)

    with db.begin():
        lock_revocation(db)
        group = db.get(ChatGroup, group_id, with_for_update=True)
        if group is None:
            raise UnknownGroup("Unknown group")
        if group.founder_user_id != caller or device_is_revoked(db, caller):
            raise Forbidden("Only the founder can publish an epoch")
        browser_group = db.get(BrowserDevice, caller) is not None

        if db.get(GroupEpoch, (group_id, epoch)) is not None:
            if ordered != roster(db, group_id, epoch):
                raise Conflict("Published epoch has a different roster")
            completed = db.scalar(select(GroupInvitation.invitation_id).where(
                GroupInvitation.group_id == group_id,
                GroupInvitation.joined_epoch == epoch,
                GroupInvitation.status == "completed",
            ))
            if invitation_id != completed:
                raise Conflict("Published epoch has a different invitation")
            _check_delivery_retry(db, group_id, epoch, membership)
        else:
            previous_epoch = current_epoch(db, group_id)
            if epoch != previous_epoch + 1:
                raise Conflict("Publish the next consecutive epoch")
            if previous_message_count is not None and archived_count(db, group_id, previous_epoch) != previous_message_count:
                raise ArchiveChanged("New messages arrived before publication. Sync and retry.")
            if caller not in members:
                raise InvalidRoster("Roster must retain the founder")

            registered = set(
                db.scalars(select(User.user_id).where(User.user_id.in_(members)))
            )
            if registered != set(members):
                raise InvalidRoster("Roster contains an unregistered user")

            previous_members = set(roster(db, group_id, previous_epoch))
            added = set(members) - previous_members
            revoked = set(revoked_members(db, group_id, previous_epoch))
            if revoked and (added or not (previous_members - set(members)) & revoked):
                raise RemovalRequired("Remove the revoked device before advancing the epoch")
            if len(added) > 1:
                raise Conflict("An epoch can add only one invited member")

            invitation = None
            if added:
                if db.scalar(select(BrowserDevice.device_id).where(
                    BrowserDevice.device_id.in_(added), BrowserDevice.revoked_at.is_not(None),
                )) is not None:
                    raise InvalidRoster("Cannot add a revoked device")
                if invitation_id is None:
                    raise Conflict("Adding a member requires a claimed invitation")
                # Operations needing both locks always acquire the group first.
                invitation = db.get(GroupInvitation, invitation_id, with_for_update=True)
                if (
                    invitation is None or invitation.status != "claimed"
                    or invitation.group_id != group_id or invitation.inviter_user_id != caller
                    or invitation.invitee_user_id not in added
                ):
                    raise Conflict("Invitation does not match this member addition")
            elif invitation_id is not None:
                raise Conflict("This epoch does not add an invited member")

            previous = _deliveries(db, group_id, previous_epoch)
            if browser_group and membership is not None and all(
                item.recipient_user_id != caller for item in membership.deliveries
            ):
                raise PublicationUpgrade("Rebuild the publication with the founder's delivery")
            if browser_group and previous_message_count is None:
                raise InvalidRoster("A browser publication requires the prior archive count")
            if membership is None and (browser_group or previous or (
                not added and set(members) == previous_members
                and archived_count(db, group_id, previous_epoch) >= EPOCH_MESSAGE_LIMIT
            )):
                raise Conflict("This group requires durable membership delivery")
            store_epoch(db, group_id, epoch, ordered)
            if membership is not None:
                _queue_membership(
                    db, group_id, epoch, caller, previous, previous_members, set(members),
                    invitation_id, membership, founder_delivery=browser_group,
                )
            if invitation is not None:
                invitation.status = "completed"
                invitation.joined_epoch = epoch
            notify_devices(db, *previous_members, *added)

        return EpochRosterResponse(
            group_id=group_id,
            epoch=epoch,
            member_user_ids=ordered,
        )

def _deliveries(db: Session, group_id: str, epoch: int) -> list[MembershipDelivery]:
    return list(db.scalars(select(MembershipDelivery).where(
        MembershipDelivery.group_id == group_id, MembershipDelivery.epoch == epoch,
    )))


def _check_delivery_retry(db: Session, group_id: str, epoch: int, membership: MembershipPublication | None) -> None:
    saved = _deliveries(db, group_id, epoch)
    if membership is None:
        if saved:
            raise Conflict("Retry with the original membership deliveries")
        return
    requested = {
        (item.delivery_id, item.recipient_user_id, item.kind, sha256(item.payload).digest())
        for item in membership.deliveries
    }
    stored = {
        (item.delivery_id, item.recipient_user_id, item.kind, item.payload_digest or sha256(item.payload).digest())
        for item in saved
    }
    if (
        not saved or requested != stored or len(membership.deliveries) != len(saved)
        or membership.leaf_user_ids != saved[0].leaf_user_ids
    ):
        raise Conflict("Published epoch has different membership deliveries")


def _queue_membership(
    db: Session, group_id: str, epoch: int, founder: str, previous: list[MembershipDelivery],
    old_members: set[str], members: set[str], invitation_id: UUID | None, publication: MembershipPublication,
    *, founder_delivery: bool,
) -> None:
    if previous:
        old_leaves = previous[0].leaf_user_ids
    else:
        old_leaves = _historical_leaves(db, group_id, epoch - 1, founder)
    added, removed = members - old_members, old_members - members
    rotation = any(item.kind == "rotation" for item in publication.deliveries)
    if rotation:
        if added or removed or invitation_id is not None:
            raise InvalidRoster("Rotation must preserve the roster")
        if archived_count(db, group_id, epoch - 1) < EPOCH_MESSAGE_LIMIT:
            raise Conflict("The prior archive epoch has not reached the rotation limit")
    elif len(added) + len(removed) != 1:
        raise InvalidRoster("A membership publication must add or remove exactly one member")
    expected_leaves: list[str | None] = [
        None if user_id is not None and user_id in removed else user_id for user_id in old_leaves
    ]
    expected_leaves.extend(sorted(added))
    if publication.leaf_user_ids != expected_leaves:
        raise InvalidRoster("Leaf roster must preserve the existing member indices")

    continuing = (old_members & members) - ({founder} if not founder_delivery else set())
    eligible = dict.fromkeys(continuing, "commit")
    eligible.update(dict.fromkeys(added, "welcome"))
    eligible.update(dict.fromkeys(removed, "removed"))
    if rotation:
        eligible = dict.fromkeys(continuing or {founder}, "rotation")
    if len({item.payload for item in publication.deliveries if item.kind in {"commit", "rotation"}}) > 1:
        raise InvalidRoster("Continuing members must receive the same Commit")
    supplied = {item.recipient_user_id: item.kind for item in publication.deliveries}
    if supplied != eligible or len(supplied) != len(publication.deliveries):
        raise InvalidRoster("Membership deliveries do not match the eligible recipients")
    if len({item.delivery_id for item in publication.deliveries}) != len(publication.deliveries):
        raise Conflict("Membership delivery ID is already in use")

    rows: list[dict[str, object]] = []
    for item in publication.deliveries:
        if bool(item.payload) != (item.kind != "removed"):
            raise InvalidRoster("Invalid membership delivery payload")
        rows.append({
            "delivery_id": item.delivery_id, "group_id": group_id, "epoch": epoch,
            "recipient_user_id": item.recipient_user_id, "kind": item.kind, "payload": item.payload,
            "leaf_user_ids": publication.leaf_user_ids, "invitation_id": invitation_id,
        })
    created = db.scalars(
        pg_insert(MembershipDelivery).values(rows)
        .on_conflict_do_nothing(index_elements=[MembershipDelivery.delivery_id])
        .returning(MembershipDelivery.delivery_id)
    ).all()
    if len(created) != len(rows):
        raise Conflict("Membership delivery ID is already in use")



def _historical_leaves(db: Session, group_id: str, through_epoch: int, founder: str) -> list[str | None]:
    leaves: list[str | None] = [founder]
    for epoch in range(1, through_epoch + 1):
        members = set(roster(db, group_id, epoch))
        active = {peer for peer in leaves if peer is not None}
        leaves = [peer if peer in members else None for peer in leaves]
        leaves.extend(sorted(members - active))
    return leaves
