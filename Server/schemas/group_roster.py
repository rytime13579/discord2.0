from pydantic import BaseModel


class GroupRosterMember(BaseModel):
    device_id: str
    username: str | None
    online: bool


class GroupRoster(BaseModel):
    epoch: int
    members: list[GroupRosterMember]
