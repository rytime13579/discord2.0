"""Worker requests and rendering data for a single conversation."""

from dataclasses import dataclass, field
from typing import Literal, Protocol
from uuid import UUID

from ..models.messaging.chat import ChatEntry, ChatSync

ChatAction = Literal["history", "sync", "live", "send", "retry", "recover", "capture"]


class ChatBackend(Protocol):
    def capture_chat(self, group_id: str) -> tuple[str, str]: ...
    def chat_history(self, group_id: str) -> tuple[ChatEntry, ...]: ...
    def send_chat(self, group_id: str, body: str) -> ChatEntry: ...
    def retry_chat(self, group_id: str, message_id: UUID) -> ChatEntry: ...
    def recover_chat(self, group_id: str, message_id: UUID) -> ChatEntry: ...
    def sync_chat(self, group_id: str) -> ChatSync: ...
    def chat_peer_urls(self, group_id: str) -> tuple[str, ...]: ...
    def chat_epoch(self, group_id: str) -> int: ...


@dataclass(frozen=True, slots=True)
class ChatRequest:
    group_id: str
    action: ChatAction
    body: str = field(default="", repr=False)
    message_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class ChatResult:
    request: ChatRequest
    history: tuple[ChatEntry, ...] | None
    status: str
    saved_draft: bool = False
    closed_id: UUID | None = None
    capture_json: str = field(default="", repr=False)


@dataclass(frozen=True, slots=True)
class Conversation:
    history: tuple[ChatEntry, ...] = ()
    status: str = ""
    draft: str = field(default="", repr=False)
    busy: bool = False
    closed_ids: frozenset[UUID] = frozenset()

    @property
    def pending(self) -> ChatEntry | None:
        return next((row for row in self.history if row.index is None), None)
