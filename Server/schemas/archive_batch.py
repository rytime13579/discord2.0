from pydantic import BaseModel

from .archived_message_response import ArchivedMessageResponse


class ArchiveBatch(BaseModel):
    active_epoch: int
    accepted: int
    limit: int
    messages: list[ArchivedMessageResponse]
    revoked_device_ids: list[str]
