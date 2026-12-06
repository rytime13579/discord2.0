from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from .public_key_package import Binary

DeliveryKind = Literal["commit", "welcome", "removed", "rotation"]


class MembershipDeliveryDraft(BaseModel):
    delivery_id: UUID
    recipient_user_id: str
    kind: DeliveryKind
    payload: Annotated[Binary, Field(max_length=1_048_576, repr=False)]


class MembershipPublication(BaseModel):
    leaf_user_ids: Annotated[list[str | None], Field(min_length=1)]
    deliveries: Annotated[list[MembershipDeliveryDraft], Field(min_length=1)]


class MembershipInboxItem(MembershipDeliveryDraft):
    group_id: str
    group_name: str
    founder_user_id: str
    epoch: int
    leaf_user_ids: list[str | None]
    invitation_id: UUID | None
    device_join_request_id: UUID | None = None
    package_id: str | None
    policy: str = "legacy"
    committer_user_id: str | None = None
    committer_signing_public_key_b64: Binary | None = None
