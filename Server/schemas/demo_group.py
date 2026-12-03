from pydantic import BaseModel


class DemoGroup(BaseModel):
    group_id: str
    group_name: str
    active_epoch: int
    last_transcript_index: int
