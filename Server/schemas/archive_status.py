from pydantic import BaseModel


class ArchiveStatus(BaseModel):
    group_id: str
    active_epoch: int
    epoch: int
    accepted: int
    limit: int
