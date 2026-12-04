from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, Field

from .public_key_package import Binary


class RotationReadiness(BaseModel):
    transcript_hash: Annotated[Binary, Field(min_length=32, max_length=32)]


class RotationTurn(BaseModel):
    token: UUID | None
    retry_after_ms: int
