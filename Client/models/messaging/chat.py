from dataclasses import dataclass, field
from uuid import UUID

from Security.models.key_models.protocols.application_message import ApplicationMessage


@dataclass(frozen=True, slots=True)
class ChatEntry:
    id: UUID
    packet: ApplicationMessage = field(repr=False)
    sender: str
    body: str = field(repr=False)
    index: int | None
    replaces: UUID | None = None


@dataclass(frozen=True, slots=True)
class ArchiveEntry:
    id: UUID
    epoch: int
    index: int


@dataclass(frozen=True, slots=True)
class ArchiveReceipt:
    group_id: str
    message_id: UUID
    index: int


@dataclass(frozen=True, slots=True)
class ChatSync:
    received: int
    missing_generation: tuple[UUID, ...]
    other_epoch: tuple[UUID, ...]
    invalid: tuple[UUID, ...]
    missing_packet: tuple[UUID, ...]
    deferred_membership: int = 0
    waiting_for_founder: bool = False


@dataclass(frozen=True, slots=True)
class ArchiveStatus:
    active_epoch: int
    epoch: int
    accepted: int
    limit: int

    @property
    def full(self) -> bool:
        return self.accepted >= self.limit
