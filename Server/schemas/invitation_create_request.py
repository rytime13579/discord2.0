from typing import Self
from uuid import UUID

from pydantic import BaseModel, field_validator, model_validator


class InvitationCreateRequest(BaseModel):
    invitee_user_id: str | None = None
    invitee_account_id: UUID | None = None

    @field_validator("invitee_user_id")
    @classmethod
    def validate_user_id(cls, value: str | None) -> str | None:
        if value is not None and (not value.strip() or "\x00" in value):
            raise ValueError("Invitee user ID must be nonblank and contain no NUL")
        return value

    @model_validator(mode="after")
    def validate_address(self) -> Self:
        if (self.invitee_user_id is None) == (self.invitee_account_id is None):
            raise ValueError("Provide exactly one invitee account or user ID")
        return self
