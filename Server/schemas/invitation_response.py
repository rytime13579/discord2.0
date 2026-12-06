from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel

InvitationStatus = Literal["pending", "accepted", "declined", "claimed", "completed", "expired"]
InvitationDirection = Literal["incoming", "outgoing"]


class InvitationResponse(BaseModel):
    invitation_id: UUID
    group_id: str
    group_name: str
    inviter_user_id: str
    invitee_user_id: str | None = None
    inviter_account_id: UUID | None = None
    invitee_account_id: UUID | None = None
    inviter_username: str | None = None
    invitee_username: str | None = None
    policy: Literal["equal-member"] | None = None
    inviter_signing_public_key_b64: str | None = None
    status: InvitationStatus
    created_at: datetime
    expires_at: datetime
    joined_epoch: int | None = None
    committer_user_id: str | None = None
    committer_signing_public_key_b64: str | None = None
