from typing import Literal
from uuid import UUID

from pydantic import BaseModel

from .public_key_package import PublicKeyPackagePayload


class AccountGroupView(BaseModel):
    group_id: str
    group_name: str
    participation: Literal["device_required", "approval_required", "join_required", "join_pending", "enrolled"]


class DeviceJoinView(BaseModel):
    request_id: UUID
    group_id: str
    account_id: UUID
    device_id: str
    package_id: str
    joined_epoch: int | None


class DeviceJoinWork(DeviceJoinView):
    key_package: PublicKeyPackagePayload
