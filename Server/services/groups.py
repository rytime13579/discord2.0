from hashlib import sha256
from uuid import UUID

from sqlalchemy import func, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from SecurityPY import EPOCH_MESSAGE_LIMIT, PublicKeyPackage, ServerSecurity
from SecurityPY.membership_wire import decode_commit, decode_welcome

from ..models import BrowserAccount, BrowserDevice, ChatGroup, EpochMember, GroupEpoch, GroupInvitation, KeyPackage
from ..models import MembershipDelivery, Message, User
from ..schemas.epoch_roster_update import EpochRosterResponse
from ..schemas.group_registration import GroupRegistration, GroupResponse
from ..schemas.group_roster import GroupRoster, GroupRosterMember
from ..schemas.membership_delivery import MembershipPublication
from ..schemas.rotation_turn import RotationTurn
from . import browser_presence, epoch_rotation
from .browser_auth import now
from .delivery_retention import device_is_revoked, lock_revocation, revoked_members
from .live_updates import account_topic, notify, notify_devices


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


class RotationTurnLost(Exception):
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


def may_complete_invitation(db: Session, group: ChatGroup, invitation: GroupInvitation, caller: str) -> bool:
    # Callers also require current membership under the group lock.
    return invitation.inviter_user_id == caller or (
        group.policy == "equal-member" and invitation.invitee_account_id is not None
        and db.get(BrowserDevice, caller) is not None
    )


def current_roster(db: Session, group_id: str, caller: str) -> GroupRoster:
    with db.begin():
        lock_revocation(db)
        if db.get(ChatGroup, group_id, with_for_update={"read": True}) is None:
            raise UnknownGroup("Unknown group")
        epoch = current_epoch(db, group_id)
        if device_is_revoked(db, caller) or db.get(EpochMember, (group_id, epoch, caller)) is None:
            raise Forbidden("Current group membership is required")

        online = {device_id for device_id, _ in browser_presence.connected_devices(db, group_id, epoch, now())}
        rows = db.execute(
            select(EpochMember.user_id, BrowserAccount.username)
            .outerjoin(BrowserDevice, BrowserDevice.device_id == EpochMember.user_id)
            .outerjoin(BrowserAccount, BrowserAccount.account_id == BrowserDevice.account_id)
            .where(EpochMember.group_id == group_id, EpochMember.epoch == epoch)
            .order_by(EpochMember.user_id)
        ).tuples()
        return GroupRoster(epoch=epoch, members=[
            GroupRosterMember(device_id=device_id, username=username, online=device_id in online)
            for device_id, username in rows
        ])


def store_epoch(
    db: Session, group_id: str, epoch: int, members: list[str], *,
    transcript_hash: bytes | None = None, committer: str | None = None, message_count: int | None = None,
) -> None:
    _ = db.execute(insert(GroupEpoch).values(
        group_id=group_id, epoch=epoch, transcript_hash=transcript_hash,
        committer_user_id=committer, previous_message_count=message_count,
    ))
    _ = db.execute(
        insert(EpochMember),
        [
            {"group_id": group_id, "epoch": epoch, "user_id": member}
            for member in members
        ],
    )


def register(db: Session, group_id: str, founder: str, data: GroupRegistration) -> GroupResponse:
    with db.begin():
        lock_revocation(db)
        user = db.get(User, founder)
        if user is None or device_is_revoked(db, founder):
            raise Forbidden("An active registered device must register the group")
        name, leaf = data.group_name, data.founder_leaf_public_key
        policy = data.policy or "legacy"
        if (leaf is not None) != (policy == "equal-member"):
            raise InvalidRoster("Equal-member registration requires the creator's genesis leaf key")
        genesis = None
        created = False
        if leaf is not None:
            genesis = ServerSecurity.genesis_transcript_hash(
                group_id, name, leaf, user.signing_public_key, policy="equal-member",
            )
            create = (
                pg_insert(ChatGroup)
                .values(group_id=group_id, group_name=name, founder_user_id=founder, policy=policy)
                .on_conflict_do_nothing(index_elements=[ChatGroup.group_id])
                .returning(ChatGroup.group_id)
            )
            created = db.scalar(create) is not None

        if created:
            store_epoch(db, group_id, 0, [founder], transcript_hash=genesis)
            notify_devices(db, founder)
            epoch = 0
        else:
            group = db.get(ChatGroup, group_id, with_for_update={"read": True})
            if group is None:
                raise InvalidRoster("New groups require equal-member genesis registration")
            if (
                group.founder_user_id != founder or group.group_name != name or group.policy != policy
                or db.get_one(GroupEpoch, (group_id, 0)).transcript_hash != genesis
            ):
                raise Conflict("Group ID already registered with different genesis details")
            epoch = current_epoch(db, group_id)
            if db.get(EpochMember, (group_id, epoch, founder)) is None:
                raise Forbidden("Current group membership is required")

        return GroupResponse(
            group_id=group_id,
            group_name=name,
            founder_user_id=founder,
            current_epoch=epoch,
            policy=policy,
        )


def claim_rotation(db: Session, group_id: str, epoch: int, caller: str, transcript_hash: bytes) -> RotationTurn:
    with db.begin():
        lock_revocation(db)
        group = db.get(ChatGroup, group_id, with_for_update=True)
        if group is None:
            raise UnknownGroup("Unknown group")
        active = current_epoch(db, group_id)
        if group.policy != "equal-member" or device_is_revoked(db, caller) or db.get(
            EpochMember, (group_id, active, caller),
        ) is None:
            raise Forbidden("An active equal-member device is required for a rotation turn")
        if active != epoch or db.get_one(GroupEpoch, (group_id, active)).transcript_hash != transcript_hash:
            raise ArchiveChanged("Apply the current group state before requesting rotation")
        if revoked_members(db, group_id, active):
            raise RemovalRequired("Remove the revoked device before rotating the epoch")
        if archived_count(db, group_id, active) != EPOCH_MESSAGE_LIMIT:
            raise Conflict("Rotation requires seven accepted messages")
        return epoch_rotation.request_turn(db, group_id, active, caller)


def publish(
    db: Session,
    group_id: str,
    epoch: int,
    caller: str,
    members: list[str],
    invitation_id: UUID | None = None,
    membership: MembershipPublication | None = None,
    previous_message_count: int | None = None,
    *,
    coordinated_rotation: bool = False,
    rotation_token: UUID | None = None,
) -> EpochRosterResponse:
    ordered = sorted(members)

    with db.begin():
        lock_revocation(db)
        group = db.get(ChatGroup, group_id, with_for_update=True)
        if group is None:
            raise UnknownGroup("Unknown group")
        equal_member = group.policy == "equal-member"
        if device_is_revoked(db, caller):
            raise Forbidden("A revoked device cannot publish an epoch")
        if not equal_member and group.founder_user_id != caller:
            raise Forbidden("Only the founder can publish an epoch under this group's legacy policy")
        browser_group = db.get(BrowserDevice, group.founder_user_id) is not None

        published = db.get(GroupEpoch, (group_id, epoch))
        if published is not None:
            publication_conflict = ArchiveChanged if equal_member else Conflict
            if equal_member:
                if epoch == 0 or db.get(EpochMember, (group_id, epoch - 1, caller)) is None:
                    raise Forbidden("Membership in the publication's base epoch is required")
                if published.committer_user_id != caller or published.previous_message_count != previous_message_count:
                    raise publication_conflict("A different publication already advanced this epoch")
            if ordered != roster(db, group_id, epoch):
                raise publication_conflict("Published epoch has a different roster")
            completed = db.scalar(select(GroupInvitation.invitation_id).where(
                GroupInvitation.group_id == group_id,
                GroupInvitation.joined_epoch == epoch,
                GroupInvitation.status == "completed",
            ))
            if invitation_id != completed:
                raise publication_conflict("Published epoch has a different invitation")
            try:
                _check_delivery_retry(db, group_id, epoch, membership)
            except Conflict as exc:
                raise publication_conflict(str(exc)) from exc
        else:
            previous_epoch = current_epoch(db, group_id)
            previous_members = set(roster(db, group_id, previous_epoch))
            if caller not in previous_members:
                raise Forbidden("Current group membership is required")
            if epoch != previous_epoch + 1:
                raise Conflict("Publish the next consecutive epoch")
            if previous_message_count is not None and archived_count(db, group_id, previous_epoch) != previous_message_count:
                raise ArchiveChanged("New messages arrived before publication. Sync and retry.")
            if caller not in members:
                raise InvalidRoster("The roster must retain the publishing device")

            registered = set(
                db.scalars(select(User.user_id).where(User.user_id.in_(members)))
            )
            if registered != set(members):
                raise InvalidRoster("Roster contains an unregistered user")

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
                    equal_member and invitation is not None and invitation.group_id == group_id
                    and not may_complete_invitation(db, group, invitation, caller)
                ):
                    raise Forbidden("This device cannot complete the invitation")
                if (
                    invitation is None or invitation.status != "claimed"
                    or invitation.group_id != group_id or not may_complete_invitation(db, group, invitation, caller)
                    or invitation.invitee_user_id not in added
                ):
                    raise Conflict("Invitation does not match this member addition")
            elif invitation_id is not None:
                raise Conflict("This epoch does not add an invited member")

            previous = _deliveries(db, group_id, previous_epoch)
            if (equal_member or browser_group) and membership is not None and all(
                item.recipient_user_id != caller for item in membership.deliveries
            ):
                raise PublicationUpgrade("Rebuild the publication with the publishing device's delivery")
            if (equal_member or browser_group) and previous_message_count is None:
                raise InvalidRoster("Publication requires the prior archive count")
            if membership is None and (equal_member or browser_group or previous or (
                not added and set(members) == previous_members
                and archived_count(db, group_id, previous_epoch) >= EPOCH_MESSAGE_LIMIT
            )):
                raise Conflict("This group requires durable membership delivery")
            if equal_member:
                if membership is None:
                    raise InvalidRoster("A signed membership publication is required")
                transcript_hash, action = _verify_equal_member_publication(
                    db, group, previous_epoch, caller, previous, previous_members, set(members),
                    invitation, membership,
                )
                if action == "rotate" and coordinated_rotation and not epoch_rotation.may_publish(
                    db, group_id, previous_epoch, caller, rotation_token,
                ):
                    raise RotationTurnLost("The browser's rotation turn is unavailable")
                store_epoch(
                    db, group_id, epoch, ordered, transcript_hash=transcript_hash, committer=caller,
                    message_count=previous_message_count,
                )
            else:
                store_epoch(db, group_id, epoch, ordered)
            if membership is not None:
                _queue_membership(
                    db, group_id, epoch, group.founder_user_id, previous, previous_members, set(members),
                    invitation_id, membership, founder_delivery=equal_member or browser_group,
                    signed_removal=equal_member,
                )
            if invitation is not None:
                invitation.status = "completed"
                invitation.joined_epoch = epoch
                notify(db, (
                    account_topic(account_id)
                    for account_id in (invitation.inviter_account_id, invitation.invitee_account_id)
                    if account_id is not None
                ))
            if equal_member:
                epoch_rotation.clear_turn(db, group_id, previous_epoch)
            notify_devices(db, *previous_members, *added)

        return EpochRosterResponse(
            group_id=group_id,
            epoch=epoch,
            member_user_ids=ordered,
        )


def _verify_equal_member_publication(
    db: Session, group: ChatGroup, base_epoch: int, caller: str, previous: list[MembershipDelivery],
    old_members: set[str], members: set[str], invitation: GroupInvitation | None,
    publication: MembershipPublication,
) -> tuple[bytes, str]:
    publisher_payloads = [item.payload for item in publication.deliveries if item.recipient_user_id == caller]
    if len(publisher_payloads) != 1:
        raise InvalidRoster("Exactly one delivery is required for the publishing device")
    payload = publisher_payloads[0]
    try:
        commit = decode_commit(payload)
    except ValueError as exc:
        raise InvalidRoster("The publishing device must supply a valid signed Commit") from exc
    if (commit.group_id, commit.epoch) != (group.group_id, base_epoch):
        raise InvalidRoster("Commit does not match this group and base epoch")

    old_leaves = previous[0].leaf_user_ids if previous else [group.founder_user_id]
    sender = commit.sender_leaf_index
    if sender >= len(old_leaves) or old_leaves[sender] != caller:
        raise Forbidden("Commit signer does not match the authenticated publishing device")
    base = db.get_one(GroupEpoch, (group.group_id, base_epoch))
    if base.transcript_hash is None:
        raise Conflict("Group is missing the verified base transcript")
    signing_key = db.get_one(User, caller).signing_public_key
    transcript = ServerSecurity.verify_commit(
        commit, policy="equal-member", transcript_hash=base.transcript_hash, expected_signing_key=signing_key,
    )
    if transcript is None:
        raise InvalidRoster("Commit signature does not match the authenticated epoch context")

    added, removed = members - old_members, old_members - members
    proposal, = commit.proposals
    if proposal.action == "add" and len(added) == 1 and not removed:
        if invitation is None or invitation.package_id is None:
            raise Conflict("Add Commit requires a claimed invitation")
        _verify_invited_package(db, invitation, proposal.invitee, old_members, publication)
    elif proposal.action == "remove" and len(removed) == 1 and not added:
        target = proposal.target_leaf_index
        if target is None or target >= len(old_leaves) or old_leaves[target] not in removed:
            raise InvalidRoster("Remove Commit does not match the removed leaf")
    elif proposal.action != "rotate" or added or removed:
        raise InvalidRoster("Commit action does not match the roster transition")
    if any(
        (item.kind == "rotation") != (proposal.action == "rotate")
        or (item.kind != "welcome" and item.payload != payload)
        for item in publication.deliveries
    ):
        raise InvalidRoster("Deliveries do not match the signed Commit")
    return transcript, proposal.action


def _verify_invited_package(
    db: Session, invitation: GroupInvitation, invitee: PublicKeyPackage | None, old_members: set[str],
    publication: MembershipPublication,
) -> None:
    if invitation.package_id is None:
        raise Conflict("Add Commit requires a claimed invitation package")
    stored = db.get_one(KeyPackage, invitation.package_id)
    expected = PublicKeyPackage(
        stored.package_id, stored.credential, stored.init_public_key, stored.leaf_public_key,
        stored.signing_public_key, stored.signature,
    )
    if stored.owner_user_id != invitation.invitee_user_id or invitee != expected:
        raise InvalidRoster("Add Commit does not match the accepted invitation package")
    if db.scalar(select(User.user_id).where(
        User.user_id.in_(old_members), User.signing_public_key == stored.signing_public_key,
    ).limit(1)) is not None:
        raise InvalidRoster("The invitee signing key is already active in this group")
    welcome_payload = next((
        item.payload for item in publication.deliveries
        if item.recipient_user_id == stored.owner_user_id and item.kind == "welcome"
    ), b"")
    try:
        welcome = decode_welcome(welcome_payload)
    except ValueError as exc:
        raise InvalidRoster("Add publication requires a valid Welcome encoding") from exc
    if welcome.package_id != stored.package_id:
        raise InvalidRoster("Welcome does not match the accepted invitation package")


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
    *, founder_delivery: bool, signed_removal: bool,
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
        if bool(item.payload) != (item.kind != "removed" or signed_removal):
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
