from typing import Annotated, ClassVar
from uuid import UUID

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, SecretStr, StringConstraints, field_validator

from .public_key_package import Binary
from .registration_challenge_request import PublicSigningKey, decode_canonical_base64


def normalize_username(value: str) -> str:
    return value.strip().lower()


class Credentials(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    username: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,31}$")]
    password: Annotated[SecretStr, Field(min_length=8, max_length=128)]

    @field_validator("username", mode="before")
    @classmethod
    def normalize_credentials_username(cls, value: object) -> object:
        return normalize_username(value) if isinstance(value, str) else value

    @field_validator("password")
    @classmethod
    def validate_password_encoding(cls, password: SecretStr) -> SecretStr:
        try:
            _ = password.get_secret_value().encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Password must be valid UTF-8") from None
        return password


DeviceSignature = Annotated[Binary, BeforeValidator(decode_canonical_base64), Field(min_length=64, max_length=64)]


class GroupApprovalProof(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    proof_b64: DeviceSignature


class DeviceProof(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    signing_public_key_b64: PublicSigningKey
    proof_b64: DeviceSignature


class BrowserSessionView(BaseModel):
    account_id: UUID
    username: str
    device_id: str | None
    device_challenge: str


class BrowserDeviceView(BaseModel):
    device_id: str
    revoked: bool
    group_approved: bool
    browser_name: str | None
    os_name: str | None
    label: str | None


class DeviceLabelUpdate(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="forbid")
    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)] | None

    @field_validator("label")
    @classmethod
    def validate_label_encoding(cls, label: str | None) -> str | None:
        if label is not None:
            try:
                if b"\x00" in label.encode("utf-8"):
                    raise ValueError("Device label contains a null character")
            except UnicodeEncodeError:
                raise ValueError("Device label must be valid UTF-8") from None
        return label


class BrowserAccountView(BaseModel):
    account_id: UUID
    username: str
