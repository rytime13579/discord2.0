"""Portable receive-state capture for throwaway demos.

The JSON contains decryption material. Every binary value is standard Base64.
The cutoff is the last committed archive index visible at capture, inclusive.
"""
from base64 import b64decode, b64encode
from typing import Annotated, ClassVar, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field

from Security.services.message_services.message_service import MessageKey

Relation = Literal["Before T", "After T"]


def validate_key(value: str) -> str:
    raw = b64decode(value, validate=True)
    if len(raw) != 32 or b64encode(raw).decode("ascii") != value:
        raise ValueError("Expected a canonical Base64 encoding of 32 bytes.")
    return value


def encode_message_key(material: MessageKey) -> str:
    return "v1." + b64encode(material.key + material.nonce).decode("ascii")


def decode_message_key(value: str) -> MessageKey:
    if not value.startswith("v1.") or len(value) != 43:
        raise ValueError("Invalid message key format.")
    raw = b64decode(value[3:], validate=True)
    material = MessageKey(raw[:16], raw[16:])
    if len(raw) != 28 or encode_message_key(material) != value:
        raise ValueError("Invalid message key format.")
    return material


Binary32 = Annotated[str, AfterValidator(validate_key)]
Name = Annotated[str, Field(min_length=1)]
Counter = Annotated[int, Field(ge=0)]


class CaptureModel(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(strict=True, frozen=True, extra="forbid")


class ReceiveLeaf(CaptureModel):
    public_signing_key: Binary32
    chain_secret: Binary32
    next_generation: Counter


class Metadata(CaptureModel):
    user_id: Name
    display_name: Name
    group_id: Name
    group_name: Name
    applied_epoch: Counter
    captured_at: AwareDatetime
    last_transcript_index: Counter

    def relation(self, index: int) -> Relation:
        return "Before T" if index <= self.last_transcript_index else "After T"


class DemoCapture(CaptureModel):
    format_version: Literal["1"]
    metadata: Metadata
    epoch_transcript_hash: Binary32
    sender_data_secret: Binary32
    leaves: Annotated[tuple[ReceiveLeaf | None, ...], Field(min_length=1)]
