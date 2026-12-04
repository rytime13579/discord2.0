from typing import Annotated

from pydantic import BaseModel, Field

from .public_key_package import Binary

Version = Annotated[int, Field(strict=True, ge=1, le=2**31 - 1)]
Ciphertext = Annotated[Binary, Field(min_length=29, max_length=2**20, repr=False)]
Salt = Annotated[Binary, Field(min_length=16, max_length=16)]


class HistoryBackupView(BaseModel):
    version: Version
    salt: Salt
    ciphertext: Ciphertext


class HistoryBackupUpdate(BaseModel):
    expected_version: Annotated[int, Field(strict=True, ge=0, lt=2**31 - 1)]
    salt: Salt
    ciphertext: Ciphertext


class HistoryEntryUpload(BaseModel):
    key_version: Version
    ciphertext: Ciphertext


class HistoryEntryView(HistoryEntryUpload):
    message_id: str
    sequence: int
