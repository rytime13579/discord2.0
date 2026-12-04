from datetime import datetime
from typing import Annotated, ClassVar
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from .public_key_package import Binary


def uncompressed_key(value: bytes) -> bytes:
    if value[0] != 4:
        raise ValueError("Expected an uncompressed public key")
    return value


PublicKey = Annotated[Binary, Field(min_length=65, max_length=65), AfterValidator(uncompressed_key)]


class PairingRequest(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")

    public_key: PublicKey


class PairingView(PairingRequest):
    pairing_id: UUID
    expires_at: datetime


class PairingEnvelope(PairingRequest):
    ciphertext: Annotated[Binary, Field(min_length=29, max_length=512, repr=False)]
