from datetime import datetime
from typing import ClassVar, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

Relationship = Literal["none", "sent", "incoming", "friend"]


class AccountView(BaseModel):
    account_id: UUID
    username: str


class DiscoveryResult(AccountView):
    relationship: Relationship


class FriendRequestCreate(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    recipient_id: UUID


class FriendRequestDecision(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    decision: Literal["accept", "decline"]


class PendingFriendRequest(BaseModel):
    request_id: UUID
    account: AccountView
    created_at: datetime


class FriendRequestInbox(BaseModel):
    incoming: list[PendingFriendRequest]
    sent: list[PendingFriendRequest]
