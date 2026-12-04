from typing import Annotated, Literal

from pydantic import BaseModel, Field, StringConstraints

from .public_key_package import Binary


GroupName = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, pattern=r"^[^\x00]+$"),
]


class GroupRegistration(BaseModel):
    group_name: GroupName
    policy: Literal["legacy", "equal-member"] | None = None
    founder_leaf_public_key: Annotated[Binary, Field(min_length=32, max_length=32)] | None = None


class GroupResponse(BaseModel):
    group_id: str
    group_name: str
    founder_user_id: str
    current_epoch: int
    policy: str = "legacy"
