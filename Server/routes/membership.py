from uuid import UUID

from fastapi import APIRouter, HTTPException, Response
from sqlalchemy import select

from ..models import ChatGroup, GroupInvitation, MembershipDelivery
from ..schemas.membership_delivery import MembershipInboxItem
from .groups import Caller, Database

router = APIRouter(
    prefix="/membership-inbox", tags=["Membership"],
    responses={401: {"description": "Missing or invalid bearer token"}},
)


@router.get("")
def inbox(caller: Caller, db: Database) -> list[MembershipInboxItem]:
    query = (
        select(MembershipDelivery, ChatGroup, GroupInvitation.package_id)
        .join(ChatGroup, ChatGroup.group_id == MembershipDelivery.group_id)
        .outerjoin(GroupInvitation, GroupInvitation.invitation_id == MembershipDelivery.invitation_id)
        .where(MembershipDelivery.recipient_user_id == caller.user_id, ~MembershipDelivery.acknowledged)
        .order_by(MembershipDelivery.group_id, MembershipDelivery.epoch, MembershipDelivery.delivery_id)
    )
    with db.begin():
        return [
            MembershipInboxItem.model_validate({
                "delivery_id": item.delivery_id, "group_id": item.group_id, "group_name": group.group_name,
                "founder_user_id": group.founder_user_id, "epoch": item.epoch, "kind": item.kind,
                "recipient_user_id": item.recipient_user_id, "payload": item.payload,
                "leaf_user_ids": item.leaf_user_ids, "invitation_id": item.invitation_id,
                "package_id": package_id if item.kind == "welcome" else None,
            })
            for item, group, package_id in db.execute(query).tuples()
        ]


@router.put(
    "/{delivery_id}/ack", status_code=204,
    responses={404: {"description": "Membership delivery unavailable"}},
)
def acknowledge(delivery_id: UUID, caller: Caller, db: Database) -> Response:
    with db.begin():
        delivery = db.scalar(select(MembershipDelivery).where(
            MembershipDelivery.delivery_id == delivery_id,
            MembershipDelivery.recipient_user_id == caller.user_id,
        ).with_for_update())
        if delivery is None:
            raise HTTPException(404, "Membership delivery unavailable")
        delivery.acknowledged = True
    return Response(status_code=204)
