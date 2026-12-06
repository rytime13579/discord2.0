from uuid import UUID

from pydantic import BaseModel


class GroupRosterMember(BaseModel):
    device_id: str
    username: str | None
    online: bool
    account_id: UUID | None = None


class GroupRoster(BaseModel):
    epoch: int
    members: list[GroupRosterMember]
