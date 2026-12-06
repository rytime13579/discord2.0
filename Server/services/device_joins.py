from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..models import BrowserDevice, BrowserSession, ChatGroup, DeviceJoinRequest, EpochMember
from ..models import GroupAccountMember, GroupEpoch, KeyPackage
from ..schemas.group_access import AccountGroupView, DeviceJoinView, DeviceJoinWork
from ..schemas.public_key_package import PublicKeyPackagePayload
from .delivery_retention import lock_revocation
from .directory import verify_package
from .group_access import account_allowed, is_approved
from .groups import Conflict, Forbidden, UnknownGroup, current_epoch
from .live_updates import account_topic, notify, notify_group


def list_groups(db: Session, session: BrowserSession) -> list[AccountGroupView]:
    latest = select(GroupEpoch.group_id, func.max(GroupEpoch.epoch).label("epoch")).group_by(GroupEpoch.group_id).subquery()
    statement = (
        select(ChatGroup, EpochMember.user_id.is_not(None), DeviceJoinRequest.request_id.is_not(None))
        .join(GroupAccountMember, GroupAccountMember.group_id == ChatGroup.group_id)
        .join(latest, latest.c.group_id == ChatGroup.group_id)
        .outerjoin(EpochMember, (EpochMember.group_id == ChatGroup.group_id)
                   & (EpochMember.epoch == latest.c.epoch) & (EpochMember.user_id == session.device_id))
        .outerjoin(DeviceJoinRequest, (DeviceJoinRequest.group_id == ChatGroup.group_id)
                   & (DeviceJoinRequest.device_id == session.device_id) & (DeviceJoinRequest.status == "pending"))
        .where(GroupAccountMember.account_id == session.account_id)
        .order_by(ChatGroup.group_name, ChatGroup.group_id)
    )
    device = db.get(BrowserDevice, session.device_id) if session.device_id is not None else None
    result: list[AccountGroupView] = []
    for group, enrolled, pending in db.execute(statement).tuples():
        if device is None:
            state = "device_required"
        elif not is_approved(device):
            state = "approval_required"
        elif enrolled:
            state = "enrolled"
        elif pending:
            state = "join_pending"
        else:
            state = "join_required"
        result.append(AccountGroupView(group_id=group.group_id, group_name=group.group_name, participation=state))
    return result


def submit(db: Session, group_id: str, device_id: str, package: PublicKeyPackagePayload) -> DeviceJoinView:
    with db.begin():
        lock_revocation(db)
        group = db.get(ChatGroup, group_id, with_for_update=True)
        if group is None or group.policy != "equal-member":
            raise UnknownGroup("Unknown equal-member group")
        device = db.get(BrowserDevice, device_id)
        if device is None or not account_allowed(db, group_id, device_id):
            raise Forbidden("An approved browser on a member account is required")
        epoch = current_epoch(db, group_id)
        existing = db.scalar(select(DeviceJoinRequest).where(
            DeviceJoinRequest.group_id == group_id, DeviceJoinRequest.device_id == device_id,
            DeviceJoinRequest.status == "pending",
        ))
        if existing is not None:
            return DeviceJoinView.model_validate(existing, from_attributes=True)
        if db.get(EpochMember, (group_id, epoch, device_id)) is not None:
            completed = db.scalar(select(DeviceJoinRequest).where(
                DeviceJoinRequest.group_id == group_id, DeviceJoinRequest.device_id == device_id,
                DeviceJoinRequest.status == "completed",
            ).order_by(DeviceJoinRequest.joined_epoch.desc()).limit(1))
            if completed is not None:
                return DeviceJoinView.model_validate(completed, from_attributes=True)
            raise Conflict("This device already belongs to the group")

        verify_package(device_id, device.signing_public_key, package)
        package_id = db.scalar(insert(KeyPackage).values(owner_user_id=device_id, **package.model_dump())
                               .on_conflict_do_nothing(index_elements=[KeyPackage.package_id]).returning(KeyPackage.package_id))
        if package_id is None:
            raise Conflict("Device joins require a fresh key package")
        row = DeviceJoinRequest(request_id=uuid4(), group_id=group_id, account_id=device.account_id,
                                device_id=device_id, package_id=package_id, status="pending")
        db.add(row)
        notify_group(db, group_id, epoch)
        notify(db, (account_topic(device.account_id),))
        return DeviceJoinView.model_validate(row, from_attributes=True)


def pending(db: Session, group_id: str, caller: str) -> list[DeviceJoinWork]:
    with db.begin():
        lock_revocation(db)
        group = db.get(ChatGroup, group_id, with_for_update={"read": True})
        if group is None or group.policy != "equal-member":
            raise UnknownGroup("Unknown equal-member group")
        if (not account_allowed(db, group_id, caller)
                or db.get(EpochMember, (group_id, current_epoch(db, group_id), caller)) is None):
            raise Forbidden("Current group membership is required")
        rows = db.execute(select(DeviceJoinRequest, KeyPackage)
                          .join(KeyPackage, KeyPackage.package_id == DeviceJoinRequest.package_id)
                          .where(DeviceJoinRequest.group_id == group_id, DeviceJoinRequest.status == "pending")
                          .order_by(DeviceJoinRequest.request_id)).tuples()
        return [
            DeviceJoinWork(
                request_id=row.request_id, group_id=row.group_id, account_id=row.account_id,
                device_id=row.device_id, package_id=row.package_id, joined_epoch=row.joined_epoch,
                key_package=PublicKeyPackagePayload.model_validate(package, from_attributes=True),
            )
            for row, package in rows
        ]
