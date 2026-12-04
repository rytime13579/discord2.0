from typing import Annotated, ClassVar
from uuid import UUID

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, SecretStr, field_validator

from .public_key_package import Binary
from .registration_challenge_request import PublicSigningKey, decode_canonical_base64


class Credentials(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    username: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,31}$")]
    password: Annotated[SecretStr, Field(min_length=8, max_length=128)]

    @field_validator("password")
    @classmethod
    def validate_password_encoding(cls, password: SecretStr) -> SecretStr:
        try:
            _ = password.get_secret_value().encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Password must be valid UTF-8") from None
        return password


class DeviceProof(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    signing_public_key_b64: PublicSigningKey
    proof_b64: Annotated[Binary, BeforeValidator(decode_canonical_base64), Field(min_length=64, max_length=64)]


class BrowserSessionView(BaseModel):
    account_id: UUID
    username: str
    device_id: str | None
    device_challenge: str


class BrowserDeviceView(BaseModel):
    device_id: str
    revoked: bool


class BrowserAccountView(BaseModel):
    account_id: UUID
    username: str
