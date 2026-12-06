from uuid import UUID

from fastapi import APIRouter, HTTPException, Response
from sqlalchemy import case, func, select

from ..models import BrowserDevice, ChatGroup, DeviceJoinRequest, EpochMember, GroupEpoch, GroupInvitation
from ..models import MembershipDelivery, User
from ..schemas.membership_delivery import MembershipInboxItem
from ..services.delivery_retention import compact_delivery, device_is_revoked, lock_revocation, prune
from ..services.group_access import device_allowed
from .groups import Caller, Database

router = APIRouter(
    prefix="/membership-inbox", tags=["Membership"],
    responses={401: {"description": "Missing or invalid bearer token"}},
)


@router.get("", response_model_exclude_unset=True,
            responses={403: {"description": "The authenticated device was revoked"}})
def inbox(caller: Caller, db: Database) -> list[MembershipInboxItem]:
    recipient_epoch = case(
        (MembershipDelivery.kind == "removed", MembershipDelivery.epoch - 1),
        else_=MembershipDelivery.epoch,
    )
    epoch_member = select(EpochMember.user_id).where(
        EpochMember.group_id == MembershipDelivery.group_id,
        EpochMember.epoch == recipient_epoch, EpochMember.user_id == caller.user_id,
    ).exists()
    query = (
        select(MembershipDelivery, ChatGroup, func.coalesce(GroupInvitation.package_id, DeviceJoinRequest.package_id),
               GroupEpoch.committer_user_id,
               User.signing_public_key)
        .join(ChatGroup, ChatGroup.group_id == MembershipDelivery.group_id)
        .join(GroupEpoch, (GroupEpoch.group_id == MembershipDelivery.group_id)
              & (GroupEpoch.epoch == MembershipDelivery.epoch))
        .outerjoin(GroupInvitation, GroupInvitation.invitation_id == MembershipDelivery.invitation_id)
        .outerjoin(DeviceJoinRequest, DeviceJoinRequest.request_id == MembershipDelivery.device_join_request_id)
        .outerjoin(User, User.user_id == GroupEpoch.committer_user_id)
        .where(MembershipDelivery.recipient_user_id == caller.user_id, ~MembershipDelivery.acknowledged,
               (ChatGroup.policy != "equal-member") | epoch_member)
        .order_by(MembershipDelivery.group_id, MembershipDelivery.epoch, MembershipDelivery.delivery_id)
    )
    with db.begin():
        lock_revocation(db)
        if device_is_revoked(db, caller.user_id):
            raise HTTPException(403, "Device is revoked")
        if not device_allowed(db, caller.user_id):
            return []
        return [
            MembershipInboxItem.model_validate({
                "delivery_id": item.delivery_id, "group_id": item.group_id, "group_name": group.group_name,
                "founder_user_id": group.founder_user_id, "epoch": item.epoch, "kind": item.kind,
                "recipient_user_id": item.recipient_user_id, "payload": item.payload,
                "leaf_user_ids": item.leaf_user_ids, "invitation_id": item.invitation_id,
                "package_id": package_id if item.kind == "welcome" else None,
                **({"device_join_request_id": item.device_join_request_id}
                   if item.device_join_request_id is not None else {}),
                **({"policy": group.policy, "committer_user_id": committer} if committer is not None else {}),
                **({"committer_signing_public_key_b64": signing_key}
                   if item.kind == "welcome" and committer is not None else {}),
            })
            for item, group, package_id, committer, signing_key in db.execute(query).tuples()
        ]


def eligible_delivery(db: Database, group: ChatGroup, item: MembershipDelivery) -> bool:
    if not device_allowed(db, item.recipient_user_id):
        return False
    if group.policy != "equal-member":
        return True
    epoch = item.epoch - 1 if item.kind == "removed" else item.epoch
    return db.get(
        EpochMember, (group.group_id, epoch, item.recipient_user_id),
    ) is not None


@router.put(
    "/{delivery_id}/ack", status_code=204,
    responses={404: {"description": "Membership delivery unavailable"},
               409: {"description": "An earlier delivery still needs acknowledgment"}},
)
def acknowledge(delivery_id: UUID, caller: Caller, db: Database) -> Response:
    with db.begin():
        lock_revocation(db)
        group_id = db.scalar(select(MembershipDelivery.group_id).where(
            MembershipDelivery.delivery_id == delivery_id,
            MembershipDelivery.recipient_user_id == caller.user_id,
        ))
        if group_id is None or device_is_revoked(db, caller.user_id):
            raise HTTPException(404, "Membership delivery unavailable")
        group = db.get_one(ChatGroup, group_id, with_for_update=True)
        delivery = db.get_one(MembershipDelivery, delivery_id)
        if not eligible_delivery(db, group, delivery):
            raise HTTPException(404, "Membership delivery unavailable")
        if not delivery.acknowledged:
            browser_group = group.policy == "equal-member" or db.get(BrowserDevice, group.founder_user_id) is not None
            if browser_group:
                earlier = db.scalar(select(MembershipDelivery.delivery_id).where(
                    MembershipDelivery.group_id == group_id,
                    MembershipDelivery.recipient_user_id == caller.user_id,
                    MembershipDelivery.epoch < delivery.epoch, ~MembershipDelivery.acknowledged,
                ).limit(1))
                if earlier is not None:
                    raise HTTPException(409, "Acknowledge earlier membership deliveries first")
            delivery.acknowledged = True
            if browser_group:
                if delivery.kind == "welcome":
                    compact_delivery(delivery)
                else:
                    prune(db, group, delivery.epoch)
    return Response(status_code=204)
