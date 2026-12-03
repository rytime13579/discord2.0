"""Tkinter signup, groups, directory, and invitations with one backend worker."""

import sqlite3
import tkinter as tk
from collections.abc import Callable
from concurrent.futures import Future
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from enum import Enum, auto
from queue import Empty, Queue
from threading import Event, Thread
from time import monotonic
from tkinter import font as tkfont
from tkinter import ttk
from typing import Literal, Protocol, cast
from uuid import UUID

from ..networking.api_client import ApiHttpError, ApiMalformedResponseError, ApiTransportError
from ..backend.client_backend import GroupStateMismatch
from ..models.messaging.chat import ChatEntry
from .chat_controls import ChatAction, ChatBackend, ChatRequest, ChatResult, Conversation
from ..networking.chat_live import SyncHints, notify_peer
from ..models.groups.group_summary import GroupSummary
from ..models.groups.membership import MembershipSyncResult
from ..models.invitations.server_invitation import ServerInvitation
from ..models.invitations.types import InvitationDecision
from ..models.accounts.user_profile import UserProfile
from ..inspection.protocol_events import ProtocolFeed, SnapshotStart
from ..inspection.protocol_snapshot import ProtocolSnapshot
from . import APP_TITLE


class SignupBackend(ChatBackend, Protocol):
    def get_registered_profile(self) -> UserProfile | None: ...

    def startup_display_name(self, configured_name: str) -> str: ...

    def register(self, display_name: str) -> UserProfile: ...

    def list_users(self) -> list[UserProfile]: ...

    def list_groups(self) -> list[GroupSummary]: ...

    def list_pending_groups(self) -> list[GroupSummary]: ...

    def create_group(self, name: str) -> GroupSummary: ...

    def retry_group_creation(self, group_id: str) -> GroupSummary: ...

    def invite_user(self, group_id: str, user_id: str) -> ServerInvitation: ...

    def list_invitations(self) -> list[ServerInvitation]: ...

    def respond_to_invitation(self, invitation_id: UUID, decision: InvitationDecision) -> ServerInvitation: ...

    def complete_join(self, invitation_id: UUID) -> None: ...

    def remove_member(self, group_id: str, user_id: str) -> None: ...

    def sync_membership(self) -> MembershipSyncResult: ...

    def group_members(self, group_id: str) -> tuple[str, ...]: ...

    def protocol_snapshot(self, group_id: str) -> ProtocolSnapshot | None: ...


@dataclass(frozen=True, slots=True)
class GroupLists:
    confirmed: tuple[GroupSummary, ...] = ()
    pending: tuple[GroupSummary, ...] = ()


@dataclass(frozen=True, slots=True)
class GroupRequest:
    value: str
    retry: bool = False


@dataclass(frozen=True, slots=True)
class GroupResult:
    lists: GroupLists | None
    status: str = ""


@dataclass(frozen=True, slots=True)
class MembershipRequest:
    action: Literal["members", "join", "remove", "sync"]
    group_id: str | None
    invitation_id: UUID | None = None
    user_id: str | None = None


@dataclass(frozen=True, slots=True)
class MembershipResult:
    request: MembershipRequest
    status: str
    groups: GroupLists | None = None
    members: tuple[str, ...] | None = None
    invitations: tuple[ServerInvitation, ...] | None = None


@dataclass(frozen=True, slots=True)
class SignupResult:
    profile: UserProfile | None = None
    error: str | None = None
    groups: GroupResult | None = None
    suggested_name: str | None = None


class _Command(Enum):
    REFRESH_DIRECTORY = auto()
    REFRESH_INVITATIONS = auto()


@dataclass(frozen=True, slots=True)
class DirectoryResult:
    users: tuple[UserProfile, ...] = ()
    error: str | None = None


@dataclass(frozen=True, slots=True)
class InviteRequest:
    group_id: str
    user_id: str


@dataclass(frozen=True, slots=True)
class DecisionRequest:
    invitation_id: UUID
    decision: InvitationDecision


@dataclass(frozen=True, slots=True)
class InvitationResult:
    items: tuple[ServerInvitation, ...] = ()
    sent: ServerInvitation | None = None
    error: str | None = None
    decision_id: UUID | None = None


def _signup_error(error: Exception) -> str:
    match error:
        case ApiTransportError(timed_out=True):
            return "Signup timed out. Try again."
        case ApiTransportError():
            return "Could not connect to the signup server."
        case ApiHttpError(status_code=404):
            return "Public signup is unavailable."
        case ApiHttpError(status_code=409):
            return "This account already exists on the server."
        case ApiHttpError(status_code=422):
            return "The server rejected signup. Check the name and try again."
        case ApiHttpError(status_code=429):
            return "Too many signup attempts. Wait before trying again."
        case ApiHttpError(status_code=503):
            return "Signup is temporarily unavailable. Try again later."
        case ApiMalformedResponseError():
            return "The server returned an invalid signup response."
        case sqlite3.Error():
            return "Could not save this account on this device."
        case ValueError():
            return "Check the display name. To resume signup, use the same name as before."
        case _:
            return "Could not complete signup."


def _directory_error(error: Exception) -> str:
    match error:
        case ApiTransportError():
            return "Could not reach the server. Try Refresh again."
        case ApiHttpError(status_code=401):
            return "The server rejected this client's saved credentials."
        case ApiHttpError(status_code=429):
            return "Too many directory requests. Wait before refreshing again."
        case _:
            return "Could not refresh available users. Try again."


def _group_error(error: Exception) -> str:
    match error:
        case GroupStateMismatch():
            return str(error)
        case ApiTransportError():
            return "Could not reach the server. Retry the pending group."
        case ApiHttpError(status_code=409):
            return "The server reported a group conflict."
        case ApiHttpError(status_code=401):
            return "The server rejected this client's saved credentials."
        case ApiMalformedResponseError():
            return "The server returned an invalid group registration."
        case sqlite3.Error():
            return "Could not save the group on this device."
        case ValueError():
            return "Enter a nonblank group name without NUL, or select a pending group."
        case _:
            return "Could not register the group. Retry it if it is pending."


def _invitation_error(error: Exception) -> str:
    match error:
        case ApiTransportError():
            return "Could not reach the invitation server."
        case ApiHttpError(status_code=401):
            return "The server rejected this client's saved credentials."
        case ApiHttpError(status_code=429):
            return "Too many invitation requests. Wait before trying again."
        case ApiHttpError(status_code=409):
            return "The server reported an invitation conflict."
        case ApiHttpError(status_code=403 | 404):
            return "The group or recipient is unavailable for this invitation."
        case ApiMalformedResponseError():
            return "The server returned invalid invitation data."
        case sqlite3.Error():
            return "Could not save the invitation decision on this device."
        case _:
            return "Could not complete the invitation request."


_RECONCILE_SECONDS = 5

_CHAT_INPUT_ERRORS = {
    "Sync the selected group before capturing.",
    "Enter a message.",
    "Retry the pending message before sending another.",
    "A newer epoch is published. Sync before sending.",
    "Epoch rotation is required. Sync to publish or wait for the founder.",
    "Apply the newer epoch before recovering this send.",
    "You are no longer a member of this group.",
}


@dataclass(frozen=True, slots=True)
class _SnapshotRequest:
    group_id: str
    response: Future[SnapshotStart | None]

    def resolve(self, backend: SignupBackend, feed: ProtocolFeed | None) -> None:
        if self.response.set_running_or_notify_cancel():
            try:
                snapshot = backend.protocol_snapshot(self.group_id)
                start = None if snapshot is None else (
                    feed.start(snapshot) if feed is not None else SnapshotStart(snapshot, 0)
                )
            except Exception as error:
                self.response.set_exception(error)
            else:
                self.response.set_result(start)


class SignupWorker:
    """Open, use, and close a backend on one thread. Results contain only UI data."""

    def __init__(
        self, open_backend: Callable[[], AbstractContextManager[SignupBackend]],
        hints: SyncHints | None = None,
        display_name: str | None = None,
        *,
        protocol_feed: ProtocolFeed | None = None,
    ) -> None:
        self.results: Queue[SignupResult | DirectoryResult | GroupResult | InvitationResult | MembershipResult | ChatResult] = Queue()
        self._requests: Queue[
            str | _Command | GroupRequest | InviteRequest | DecisionRequest | MembershipRequest
            | ChatRequest | _SnapshotRequest | None
        ] = Queue()
        self._hints: SyncHints | None = hints
        self._protocol_feed: ProtocolFeed | None = protocol_feed
        self._next_reconcile: float = 0.0
        self._known_groups: GroupLists | None = None
        self._stopping: Event = Event()
        self._thread: Thread = Thread(target=self._run, args=(open_backend, display_name), name="signup", daemon=False)
        self._thread.start()

    def submit(self, display_name: str) -> None:
        self._requests.put(display_name)

    def refresh_directory(self) -> None:
        self._requests.put(_Command.REFRESH_DIRECTORY)

    def submit_group(self, request: GroupRequest) -> None:
        self._requests.put(request)

    def refresh_invitations(self) -> None:
        self._requests.put(_Command.REFRESH_INVITATIONS)

    def invite_user(self, request: InviteRequest) -> None:
        self._requests.put(request)

    def respond_to_invitation(self, request: DecisionRequest) -> None:
        self._requests.put(request)

    def change_membership(self, request: MembershipRequest) -> None:
        self._requests.put(request)

    def request_chat(self, request: ChatRequest) -> None:
        self._requests.put(request)

    def request_protocol_snapshot(self, group_id: str) -> Future[SnapshotStart | None]:
        response: Future[SnapshotStart | None] = Future()
        self._requests.put(_SnapshotRequest(group_id, response))
        return response

    def close(self) -> None:
        if not self._stopping.is_set():
            self._stopping.set()
            self._requests.put(None)

    def join(self) -> None:
        self._thread.join()

    def _run(
        self, open_backend: Callable[[], AbstractContextManager[SignupBackend]], display_name: str | None,
    ) -> None:
        try:
            with open_backend() as backend:
                if self._stopping.is_set():
                    return
                profile = backend.get_registered_profile()
                if profile is None and display_name is not None:
                    name = backend.startup_display_name(display_name)
                    profile = self._register(backend, name, suggested_name=name)
                else:
                    groups = self._load_groups(backend) if profile is not None else None
                    self.results.put(SignupResult(profile=profile, groups=groups))
                    self._update_hints(groups)
                while not self._stopping.is_set():
                    try:
                        request = self._requests.get(timeout=0.25 if self._hints is not None else None)
                    except Empty:
                        if profile is not None:
                            self._reconcile(backend)
                        continue
                    if request is None or self._stopping.is_set():
                        return
                    if isinstance(request, str):
                        profile = self._register(backend, request)
                    elif isinstance(request, GroupRequest):
                        group_result = self._register_group(backend, request)
                        self._update_hints(group_result)
                        self.results.put(group_result)
                    elif isinstance(request, MembershipRequest):
                        member_result = self._membership(backend, request)
                        if member_result.groups is not None:
                            self._update_hints(GroupResult(member_result.groups))
                        self.results.put(member_result)
                    elif isinstance(request, ChatRequest):
                        self.results.put(self._chat(backend, request))
                        if request.action != "history":
                            self._refresh_active_groups(backend)
                    elif isinstance(request, _SnapshotRequest):
                        request.resolve(backend, self._protocol_feed)
                    elif isinstance(request, (InviteRequest, DecisionRequest)) or request is _Command.REFRESH_INVITATIONS:
                        self.results.put(self._invitations(backend, request))
                    else:
                        try:
                            self.results.put(DirectoryResult(users=tuple(backend.list_users())))
                        except Exception as error:
                            self.results.put(DirectoryResult(error=_directory_error(error)))
        except Exception:
            self.results.put(SignupResult(error="Could not open local account data. Check the client settings."))


    def _register(
        self, backend: SignupBackend, name: str, *, suggested_name: str | None = None,
    ) -> UserProfile | None:
        try:
            profile = backend.register(name)
        except Exception as error:
            self.results.put(SignupResult(error=_signup_error(error), suggested_name=suggested_name))
            return None
        groups = self._load_groups(backend)
        self._update_hints(groups)
        self.results.put(SignupResult(profile=profile, groups=groups))
        return profile

    def _update_hints(self, result: GroupResult | None) -> None:
        if result is not None and result.lists is not None:
            self._known_groups = result.lists
            if self._hints is not None:
                self._hints.set_active(group.id for group in result.lists.confirmed)

    def _refresh_active_groups(self, backend: SignupBackend) -> None:
        result = self._load_groups(backend)
        if result.lists is not None and result.lists != self._known_groups:
            self._update_hints(result)
            self.results.put(result)

    def _reconcile(self, backend: SignupBackend) -> None:
        hints = self._hints
        if hints is None:
            return
        periodic = monotonic() >= self._next_reconcile
        requested = hints.drain()
        if periodic:
            try:
                _ = backend.sync_membership()
            except Exception:
                pass  # The next reconciliation retries the authenticated inbox.
            self._refresh_active_groups(backend)
            self._next_reconcile = monotonic() + _RECONCILE_SECONDS
        if self._known_groups is not None:
            for group in self._known_groups.confirmed:
                if self._stopping.is_set():
                    break
                if periodic or group.id in requested:
                    self.results.put(self._chat(backend, ChatRequest(group.id, "live")))
            if periodic or requested:
                self._refresh_active_groups(backend)

    def _notify(self, backend: ChatBackend, group_id: str) -> None:
        if self._hints is None or self._stopping.is_set():
            return
        try:
            urls = backend.chat_peer_urls(group_id)
        except Exception:
            return
        for url in urls:
            if self._stopping.is_set():
                break
            try:
                notify_peer(url, group_id)
            except Exception:
                continue  # The HTTP receipt is already durable.

    def _sync_chat(self, backend: ChatBackend, group_id: str) -> str:
        epoch = backend.chat_epoch(group_id)
        sync = backend.sync_chat(group_id)
        if backend.chat_epoch(group_id) != epoch:
            self._notify(backend, group_id)
        if sync.waiting_for_founder:
            return "Waiting for the founder to rotate. Sync again before sending."
        if sync.other_epoch or sync.deferred_membership or sync.missing_generation or sync.missing_packet:
            return "Waiting for earlier messages or membership updates. Sync again."
        if sync.invalid:
            return "Some messages could not be verified."
        return "Up to date."

    def _chat(self, backend: ChatBackend, request: ChatRequest) -> ChatResult:
        gid, action = request.group_id, request.action
        saved_draft = False
        closed_id = None
        capture_json = ""
        status = ""
        before: tuple[ChatEntry, ...] | None = None
        try:
            before = backend.chat_history(gid)
            if action in ("sync", "live"):
                status = self._sync_chat(backend, gid)
            elif action == "capture":
                capture_json, status = backend.capture_chat(gid)
            elif action != "history":
                if action == "send":
                    _ = backend.send_chat(gid, request.body)
                    saved_draft = True
                elif request.message_id is not None:
                    operation = backend.retry_chat if action == "retry" else backend.recover_chat
                    _ = operation(gid, request.message_id)
                self._notify(backend, gid)
                status = "Sent."
                try:
                    # An acknowledged seventh send lets a founder publish promptly.
                    sync_status = self._sync_chat(backend, gid)
                    if sync_status != "Up to date.":
                        status = f"Sent. {sync_status}"
                except Exception:
                    pass
        except Exception as error:
            if isinstance(error, ApiTransportError):
                status = "Server unavailable. Sync or retry when connected."
            elif isinstance(error, ApiHttpError) and error.archive_rejection == "epoch-closed":
                closed_id = request.message_id
                status = "Epoch closed. Sync, then recover the pending send."
            elif isinstance(error, ApiHttpError) and error.archive_rejection == "epoch-full":
                status = "Epoch full. Sync to rotate or wait for the founder."
            elif isinstance(error, ApiHttpError) and error.status_code == 403:
                status = "Chat access changed. Sync membership."
            elif isinstance(error, ValueError):
                message = str(error)
                status = message if message in _CHAT_INPUT_ERRORS else "Chat state changed. Sync and try again."
            else:
                status = "Chat operation failed. Sync before trying again."
        try:
            history = backend.chat_history(gid) if action != "history" else before
        except Exception:
            history = None
        if action == "send" and not saved_draft and history is not None and before is not None:
            old_ids = {row.id for row in before}
            added = next((row for row in history if row.id not in old_ids and row.index is None
                          and row.body == request.body), None)
            if added is not None:
                saved_draft = True
                if status.startswith("Epoch closed."):
                    closed_id = added.id
        return ChatResult(request, history, status, saved_draft, closed_id, capture_json)

    @staticmethod
    def _invitations(
        backend: SignupBackend, request: InviteRequest | DecisionRequest | _Command
    ) -> InvitationResult:
        decision_id = request.invitation_id if isinstance(request, DecisionRequest) else None
        try:
            if isinstance(request, InviteRequest):
                return InvitationResult(sent=backend.invite_user(request.group_id, request.user_id))
            if isinstance(request, DecisionRequest):
                return InvitationResult(
                    sent=backend.respond_to_invitation(request.invitation_id, request.decision),
                    decision_id=request.invitation_id,
                )
            return InvitationResult(items=tuple(backend.list_invitations()))
        except Exception as error:
            return InvitationResult(error=_invitation_error(error), decision_id=decision_id)

    @staticmethod
    def _load_groups(backend: SignupBackend, status: str = "") -> GroupResult:
        try:
            groups = GroupLists(tuple(backend.list_groups()), tuple(backend.list_pending_groups()))
        except Exception:
            return GroupResult(None, f"{status} Could not load local groups.".strip())
        return GroupResult(groups, status)

    def _membership(self, backend: SignupBackend, request: MembershipRequest) -> MembershipResult:
        status = ""
        invitations: tuple[ServerInvitation, ...] | None = None
        try:
            match request:
                case MembershipRequest("members", str() as group_id):
                    return MembershipResult(request, "", members=backend.group_members(group_id))
                case MembershipRequest("join", _, UUID() as invitation_id):
                    backend.complete_join(invitation_id)
                    status = "Join published. The invitee can sync membership."
                case MembershipRequest("remove", str() as group_id, _, str() as user_id):
                    backend.remove_member(group_id, user_id)
                    status = "Member removed."
                case MembershipRequest("sync"):
                    result = backend.sync_membership()
                    status = f"Membership synced. Applied: {result.applied}. Deferred: {result.deferred}."
                case _:
                    raise ValueError("Invalid membership action.")
        except ApiTransportError:
            status = "Could not reach the server. Use Sync membership to retry."
        except ApiHttpError:
            status = "The server rejected membership sync or publication."
        except Exception:
            status = "Could not apply membership. Check the saved group and retry sync."

        if request.action == "join" and status.startswith("Join published"):
            try:
                invitations = tuple(backend.list_invitations())
            except Exception:
                pass
        groups = self._load_groups(backend).lists
        members: tuple[str, ...] | None = None
        if request.group_id is not None:
            try:
                members = backend.group_members(request.group_id)
            except Exception:
                pass
        return MembershipResult(request, status, groups, members, invitations)

    def _register_group(self, backend: SignupBackend, request: GroupRequest) -> GroupResult:
        try:
            if request.retry:
                _ = backend.retry_group_creation(request.value)
            else:
                _ = backend.create_group(request.value)
        except Exception as error:
            return self._load_groups(backend, _group_error(error))
        return self._load_groups(backend, "Group registered.")


@dataclass(frozen=True, slots=True)
class SignupState:
    status: str = ""
    suggested_name: str | None = None
    show_form: bool = False
    can_submit: bool = False
    profile: UserProfile | None = None
    users: tuple[UserProfile, ...] = ()
    directory_status: str = ""
    refreshing: bool = False
    groups: GroupLists = GroupLists()
    group_status: str = ""
    group_busy: bool = False

    selected_group_id: str | None = None
    selected_user_id: str | None = None
    invitations: tuple[ServerInvitation, ...] = ()
    invitation_status: str = ""
    invitation_busy: bool = False

    selected_invitation_id: UUID | None = None
    decisions_needing_refresh: frozenset[UUID] = frozenset()

    members: tuple[str, ...] = ()
    membership_status: str = ""
    membership_busy: bool = False
    chat: Conversation = Conversation()

    def display_names(self) -> dict[str, str]:
        return {user.id: user.display_name for user in self.users}

    def chat_sender_labels(self) -> tuple[str, ...]:
        names = self.display_names()
        if self.profile is not None:
            names[self.profile.id] = self.profile.display_name
        return tuple(names.get(row.sender) or "Unknown sender" for row in self.chat.history)

    def can_decide(self) -> bool:
        invitation_id = self.selected_invitation_id
        return (
            not self.invitation_busy and invitation_id is not None
            and invitation_id not in self.decisions_needing_refresh
            and any(item.invitation_id == invitation_id and item.status == "pending" for item in self.incoming())
        )

    def incoming(self) -> tuple[ServerInvitation, ...]:
        profile = self.profile
        if profile is None:
            return ()
        return tuple(item for item in self.invitations if item.invitee_user_id == profile.id)

    def outgoing(self) -> tuple[ServerInvitation, ...]:
        profile = self.profile
        if profile is None:
            return ()
        return tuple(item for item in self.invitations if item.inviter_user_id == profile.id)


class SignupController:
    """Coordinate submission and results on the UI thread."""

    def __init__(self, worker: SignupWorker, render: Callable[[SignupState], None],
                 copy_capture: Callable[[str], None] | None = None) -> None:
        self._worker: SignupWorker = worker
        self._copy_capture: Callable[[str], None] | None = copy_capture
        self._render: Callable[[SignupState], None] = render
        self._state: SignupState = SignupState(status="Checking local account…")
        self._closed: bool = False
        self._conversations: dict[str, Conversation] = {}
        self._next_chat_directory_refresh: float = 0.0
        self._render(self._state)

    def submit(self, display_name: str) -> None:
        if self._closed or not self._state.can_submit:
            return
        self._show(SignupState(status="Creating account…", show_form=True))
        self._worker.submit(display_name)

    def refresh_directory(self) -> None:
        if self._closed or self._state.profile is None or self._state.refreshing:
            return
        self._show(replace(self._state, directory_status="Loading available users…", refreshing=True))
        self._worker.refresh_directory()

    def create_group(self, name: str) -> None:
        self._submit_group(GroupRequest(name))

    def retry_group_creation(self, group_id: str) -> None:
        if any(group.id == group_id for group in self._state.groups.pending):
            self._submit_group(GroupRequest(group_id, retry=True))

    def _submit_group(self, request: GroupRequest) -> None:
        if self._closed or self._state.profile is None or self._state.group_busy:
            return
        self._show(replace(self._state, group_status="Registering group…", group_busy=True))
        self._worker.submit_group(request)

    def select_group(self, group_id: str | None) -> None:
        if self._closed or group_id == self._state.selected_group_id:
            return
        if group_id is None or any(group.id == group_id for group in self._state.groups.confirmed):
            self._show(replace(self._state, selected_group_id=group_id, members=()))
            if group_id is not None:
                self._worker.change_membership(MembershipRequest("members", group_id))

    def edit_draft(self, text: str) -> None:
        group_id = self._state.selected_group_id
        if not self._closed and group_id is not None:
            chat = replace(self._state.chat, draft=text)
            self._conversations[group_id] = chat
            self._state = replace(self._state, chat=chat)

    def request_chat(self, action: ChatAction) -> None:
        group_id, chat = self._state.selected_group_id, self._state.chat
        if self._closed or group_id is None or chat.busy:
            return
        pending = chat.pending
        if action == "send" and (pending is not None or not chat.draft.strip()):
            return
        if action in ("retry", "recover"):
            if pending is None or ((pending.id in chat.closed_ids) != (action == "recover")):
                return
        self._conversations[group_id] = replace(chat, busy=True, status="Working…")
        self._show(self._state)
        self._worker.request_chat(ChatRequest(
            group_id, action, chat.draft if action == "send" else "",
            pending.id if pending is not None and action in ("retry", "recover") else None,
        ))

    def _show_chat(self, result: ChatResult) -> None:
        group_id = result.request.group_id
        if not any(group.id == group_id for group in self._state.groups.confirmed):
            return
        chat = self._conversations.get(group_id, Conversation())
        if result.capture_json and self._copy_capture:
            self._copy_capture(result.capture_json)
        history = chat.history if result.history is None else result.history
        closed_ids = set(chat.closed_ids)
        if result.closed_id is not None:
            closed_ids.add(result.closed_id)
        closed_ids &= {entry.id for entry in history if entry.index is None}
        draft = "" if result.saved_draft and chat.draft == result.request.body else chat.draft
        background = result.request.action == "live"
        status = result.status
        if background and (chat.busy or ((chat.pending is not None) and status == "Up to date.")):
            status = chat.status
        self._conversations[group_id] = Conversation(
            history, status, draft, chat.busy if background else False, frozenset(closed_ids),
        )
        if group_id == self._state.selected_group_id:
            self._show(self._state)
            self._refresh_chat_directory(history)

    def _refresh_chat_directory(self, history: tuple[ChatEntry, ...]) -> None:
        state = self._state
        now = monotonic()
        if state.profile is None or state.refreshing or now < self._next_chat_directory_refresh:
            return
        names = state.display_names()
        if any(row.sender != state.profile.id and not names.get(row.sender) for row in history):
            self._next_chat_directory_refresh = now + _RECONCILE_SECONDS
            self.refresh_directory()

    def select_user(self, user_id: str | None) -> None:
        if self._closed or user_id == self._state.selected_user_id:
            return
        if user_id is None or any(user.id == user_id for user in self._state.users):
            self._show(replace(self._state, selected_user_id=user_id))

    def invite_user(self) -> None:
        group_id, user_id = self._state.selected_group_id, self._state.selected_user_id
        if self._closed or self._state.profile is None or self._state.invitation_busy:
            return
        if group_id is not None and user_id is not None:
            self._show(replace(self._state, invitation_status="Sending invitation…", invitation_busy=True))
            self._worker.invite_user(InviteRequest(group_id, user_id))

    def refresh_invitations(self) -> None:
        if self._closed or self._state.profile is None or self._state.invitation_busy:
            return
        self._show(replace(self._state, invitation_status="Loading invitations…", invitation_busy=True))
        self._worker.refresh_invitations()

    def select_invitation(self, invitation_id: UUID | None) -> None:
        if self._closed or invitation_id == self._state.selected_invitation_id:
            return
        if invitation_id is None or any(item.invitation_id == invitation_id for item in self._state.incoming()):
            self._show(replace(self._state, selected_invitation_id=invitation_id))

    def respond_to_invitation(self, decision: InvitationDecision) -> None:
        invitation_id = self._state.selected_invitation_id
        if self._closed or invitation_id is None or not self._state.can_decide():
            return
        self._show(replace(self._state, invitation_status="Saving decision…", invitation_busy=True))
        self._worker.respond_to_invitation(DecisionRequest(invitation_id, decision))

    def _show_invitations(self, result: InvitationResult) -> None:
        needs_refresh: frozenset[UUID] = self._state.decisions_needing_refresh
        if result.error is not None:
            message = result.error
            if result.decision_id is not None:
                needs_refresh = needs_refresh | {result.decision_id}
                message = f"{message} Refresh invitations before trying again."
            self._show(replace(
                self._state, invitation_status=message, invitation_busy=False,
                decisions_needing_refresh=needs_refresh,
            ))
            return
        items = self._state.invitations if result.sent is not None else result.items
        rows = {item.invitation_id: item for item in items}
        if result.sent is not None:
            rows[result.sent.invitation_id] = result.sent
            status = f"Invitation status: {result.sent.status}."
            if result.decision_id is not None and result.sent.status in ("accepted", "claimed"):
                status += " Waiting for group setup."
        else:
            needs_refresh = frozenset()
            status = "" if rows else "No invitations."
        selected = self._state.selected_invitation_id
        self._show(replace(
            self._state, invitations=tuple(rows.values()), invitation_status=status, invitation_busy=False,
            selected_invitation_id=selected if selected in rows else None,
            decisions_needing_refresh=needs_refresh,
        ))

    def complete_join(self, invitation_id: UUID) -> None:
        invitation = next((item for item in self._state.outgoing() if item.invitation_id == invitation_id), None)
        if invitation is not None and invitation.status in ("accepted", "claimed"):
            self._change_membership(MembershipRequest("join", invitation.group_id, invitation_id))

    def remove_member(self, user_id: str) -> None:
        profile, group_id = self._state.profile, self._state.selected_group_id
        if (
            group_id is not None and profile is not None and user_id != profile.id and user_id in self._state.members
            and any(group.id == group_id and group.founder_id == profile.id for group in self._state.groups.confirmed)
        ):
            self._change_membership(MembershipRequest("remove", group_id, user_id=user_id))

    def sync_membership(self) -> None:
        self._change_membership(MembershipRequest("sync", self._state.selected_group_id))

    def _change_membership(self, request: MembershipRequest) -> None:
        if self._closed or self._state.profile is None or self._state.membership_busy:
            return
        self._show(replace(self._state, membership_busy=True, membership_status="Working on membership…"))
        self._worker.change_membership(request)

    def _show_membership(self, result: MembershipResult) -> None:
        selected = self._state.selected_group_id
        members = self._state.members
        if result.request.group_id == selected and result.members is not None:
            members = result.members
        if result.request.action == "members":
            if result.request.group_id == selected and (members != self._state.members or result.status):
                self._show(replace(self._state, members=members, membership_status=result.status))
            return
        groups = result.groups or self._state.groups
        if not any(group.id == selected for group in groups.confirmed):
            selected, members = None, ()
        self._show(replace(
            self._state, groups=groups, selected_group_id=selected, members=members,
            membership_status=result.status, membership_busy=False,
            invitations=self._state.invitations if result.invitations is None else result.invitations,
        ))
        if selected is not None and selected != result.request.group_id:
            self._worker.change_membership(MembershipRequest("members", selected))

    def poll(self) -> None:
        if self._closed:
            return
        try:
            result = self._worker.results.get_nowait()
        except Empty:
            return
        if isinstance(result, ChatResult):
            self._show_chat(result)
        elif isinstance(result, MembershipResult):
            self._show_membership(result)
        elif isinstance(result, InvitationResult):
            self._show_invitations(result)
        elif isinstance(result, DirectoryResult):
            if result.error is not None:
                self._show(replace(self._state, directory_status=result.error, refreshing=False))
            else:
                status = "" if result.users else "No other users are registered."
                selected = self._state.selected_user_id
                if not any(user.id == selected for user in result.users):
                    selected = None
                self._show(replace(
                    self._state, users=result.users, selected_user_id=selected, directory_status=status, refreshing=False,
                ))
        elif isinstance(result, GroupResult):
            groups = result.lists or self._state.groups
            selected = self._state.selected_group_id
            membership_status = self._state.membership_status
            if selected is not None and not any(group.id == selected for group in groups.confirmed):
                selected = None
                membership_status = "The selected group is no longer active. Choose another group."
            self._show(replace(
                self._state, groups=groups, selected_group_id=selected, membership_status=membership_status,
                group_status=result.status, group_busy=False,
            ))
        elif result.profile is not None:
            groups = result.groups or GroupResult(None)
            self._show(SignupState(
                profile=result.profile, directory_status="Click Refresh to load available users.",
                groups=groups.lists or GroupLists(), group_status=groups.status,
            ))
        elif result.error is None or self._state.show_form or result.suggested_name is not None:
            self._show(SignupState(
                status=result.error or "", show_form=True, can_submit=True, suggested_name=result.suggested_name,
            ))
        else:
            self._show(SignupState(status=result.error))

    def close(self) -> None:
        self._closed = True
        self._worker.close()

    def _show(self, state: SignupState) -> None:
        self._state = replace(state, chat=self._conversations.get(state.selected_group_id or "", Conversation()))
        self._render(self._state)


class SignupFrontend:
    """Show signup or the restored account on the Tkinter thread."""

    def __init__(self, root: tk.Tk, worker: SignupWorker, demo: bool = False) -> None:
        self._root: tk.Tk = root
        root.title(APP_TITLE)
        root.geometry("760x660")
        root.minsize(500, 460)
        style = ttk.Style(root)
        style.configure("Title.TLabel", font=("TkDefaultFont", 17, "bold"))
        line_height = int(tkfont.nametofont("TkDefaultFont", root=root).metrics("linespace"))
        style.configure("Directory.Treeview", rowheight=line_height + max(8, line_height // 2))
        style.configure("Directory.Treeview.Heading", padding=(6, 4))

        card = ttk.Frame(root, padding=10)
        card.pack(fill="both", expand=True)
        ttk.Label(card, text=APP_TITLE, style="Title.TLabel").pack(anchor="w")
        self._form: ttk.Frame = ttk.Frame(card)
        ttk.Label(self._form, text="Display name").pack(anchor="w", pady=(22, 4))
        self._name: ttk.Entry = ttk.Entry(self._form, width=36)
        self._name.pack(fill="x")
        self._button: ttk.Button = ttk.Button(self._form, text="Register", command=self._submit)
        self._button.pack(anchor="w", pady=(10, 4))
        _ = self._name.bind("<Return>", lambda _event: self._submit())
        self._status: tk.StringVar = tk.StringVar(master=root)
        self._status_label: ttk.Label = ttk.Label(card, textvariable=self._status, wraplength=370)
        self._status_label.pack(anchor="w", pady=(10, 0))

        self._membership_bar: ttk.Frame = ttk.Frame(card)
        self._sync: ttk.Button = ttk.Button(
            self._membership_bar, text="Sync membership", command=lambda: self._controller.sync_membership(),
        )
        self._sync.pack(side="left")
        self._membership_status: tk.StringVar = tk.StringVar(master=root)
        ttk.Label(self._membership_bar, textvariable=self._membership_status, wraplength=390).pack(
            side="left", padx=(8, 0),
        )
        self._tabs: ttk.Notebook = ttk.Notebook(card)
        groups = ttk.Frame(self._tabs, padding=8)
        self._directory: ttk.Frame = ttk.Frame(self._tabs, padding=8)
        self._tabs.add(groups, text="Your groups")
        self._tabs.add(self._directory, text="Available users")
        self._invitation_tab: ttk.Frame = ttk.Frame(self._tabs, padding=8)
        self._tabs.add(self._invitation_tab, text="Invitations")
        group_input = ttk.Frame(groups)
        group_input.pack(fill="x", pady=(0, 6))
        ttk.Label(group_input, text="Group name").pack(side="left", padx=(0, 6))
        self._group_name: ttk.Entry = ttk.Entry(group_input)
        self._group_name.pack(side="left", fill="x", expand=True)
        self._create_button: ttk.Button = ttk.Button(group_input, text="Create group", command=self._create_group)
        self._create_button.pack(side="left", padx=(5, 0))
        self._confirmed: ttk.Treeview = self._directory_table(groups, "Group name", "Group ID", height=1)
        group_actions = ttk.Frame(groups)
        group_actions.pack(fill="x", pady=(5, 2))
        ttk.Button(group_actions, text="Open chat", command=self._open_chat).pack(side="left", padx=(0, 5))
        ttk.Button(group_actions, text="Copy group ID", command=lambda: self._copy_id(self._confirmed)).pack(side="left")
        _ = groups.bind("<Configure>", self._resize_group_rows)
        _ = self._confirmed.bind("<<TreeviewSelect>>", lambda _event: self._select_group())
        member_actions = ttk.Frame(groups)
        member_actions.pack(fill="x", pady=(6, 5))
        ttk.Label(member_actions, text="Applied members").pack(side="left", padx=(0, 5))
        self._members: ttk.Combobox = ttk.Combobox(member_actions, state="readonly", width=12)
        self._members.pack(side="left", fill="x", expand=True)
        _ = self._members.bind("<<ComboboxSelected>>", lambda _event: self._update_membership_buttons())
        self._remove_member: ttk.Button = ttk.Button(member_actions, text="Remove member", command=self._remove_selected_member)
        self._remove_member.pack(side="left", padx=(5, 0))
        self._shown_members: tuple[str, ...] = ()
        self._membership_busy: bool = False
        self._may_remove: bool = False
        self._ready_joins: frozenset[str] = frozenset()
        pending_actions = ttk.Frame(groups)
        pending_actions.pack(fill="x", pady=(5, 4))
        ttk.Label(pending_actions, text="Pending registration").pack(side="left", padx=(0, 6))
        self._retry_button: ttk.Button = ttk.Button(pending_actions, text="Retry", command=self._retry_group)
        self._retry_button.pack(side="left")
        self._pending: ttk.Treeview = self._directory_table(groups, "Group name", "Group ID", height=1)
        ttk.Button(pending_actions, text="Copy pending ID", command=lambda: self._copy_id(self._pending)).pack(
            side="left", padx=5,
        )
        _ = self._pending.bind("<<TreeviewSelect>>", lambda _event: self._update_retry())
        self._group_status: tk.StringVar = tk.StringVar(master=root)
        ttk.Label(groups, textvariable=self._group_status, wraplength=430).pack(anchor="w")
        self._shown_groups: GroupLists = GroupLists()
        self._group_busy: bool = False
        ttk.Label(self._directory, text="Available users").pack(anchor="w", pady=(0, 6))
        self._users: ttk.Treeview = self._directory_table(self._directory, "Display name", "User ID", height=5)
        _ = self._users.bind("<<TreeviewSelect>>", lambda _event: self._select_user())
        self._refresh_button: ttk.Button = ttk.Button(self._directory, text="Refresh", command=self._refresh)
        self._refresh_button.pack(anchor="w", pady=(6, 0))
        self._directory_status: tk.StringVar = tk.StringVar(master=root)
        ttk.Label(self._directory, textvariable=self._directory_status, wraplength=370).pack(anchor="w")
        self._rendered_users: tuple[UserProfile, ...] = ()

        self._invite_target: tk.StringVar = tk.StringVar(master=root)
        ttk.Label(self._directory, textvariable=self._invite_target).pack(anchor="w", pady=(6, 0))
        self._invite_button: ttk.Button = ttk.Button(self._directory, text="Invite", command=self._invite)
        self._invite_button.pack(anchor="w")

        self._invitation_status: tk.StringVar = tk.StringVar(master=root)
        ttk.Label(self._directory, textvariable=self._invitation_status, wraplength=430).pack(anchor="w")
        ttk.Label(self._invitation_tab, textvariable=self._invitation_status, wraplength=430).pack(anchor="w")
        self._invitation_refresh: ttk.Button = ttk.Button(
            self._invitation_tab, text="Refresh", command=self._refresh_invitations,
        )
        self._invitation_refresh.pack(anchor="w", pady=(0, 6))
        self._incoming: ttk.Treeview = self._invitation_table(self._invitation_tab, "Incoming", "From")
        _ = self._incoming.bind("<<TreeviewSelect>>", lambda _event: self._select_invitation())
        decisions = ttk.Frame(self._invitation_tab)
        decisions.pack(fill="x", pady=(0, 8))
        self._accept: ttk.Button = ttk.Button(
            decisions, text="Accept", command=lambda: self._controller.respond_to_invitation("accept"),
        )
        self._accept.pack(side="left")
        self._decline: ttk.Button = ttk.Button(
            decisions, text="Decline", command=lambda: self._controller.respond_to_invitation("decline"),
        )
        self._decline.pack(side="left", padx=(6, 0))
        self._decision_hint: tk.StringVar = tk.StringVar(master=root)
        ttk.Label(decisions, textvariable=self._decision_hint).pack(side="left", padx=(8, 0))
        self._outgoing: ttk.Treeview = self._invitation_table(self._invitation_tab, "Outgoing", "To")
        _ = self._outgoing.bind("<<TreeviewSelect>>", lambda _event: self._update_membership_buttons())
        self._join: ttk.Button = ttk.Button(
            self._invitation_tab, text="Complete join", command=self._complete_selected_join,
        )
        self._join.pack(anchor="w")
        self._shown_invitations: tuple[ServerInvitation, ...] = ()
        self._invitation_users: tuple[UserProfile, ...] = ()

        self._chat_tab: ttk.Frame = ttk.Frame(self._tabs, padding=8)
        self._tabs.add(self._chat_tab, text="Chat")
        self._chat_group: ttk.Combobox = ttk.Combobox(self._chat_tab, state="readonly")
        self._chat_group.pack(fill="x", pady=(0, 4))
        self._chat_group_ids: tuple[str, ...] = ()
        _ = self._chat_group.bind("<<ComboboxSelected>>", lambda _event: self._select_chat_group())
        transcript = ttk.Frame(self._chat_tab)
        transcript.pack(fill="both", expand=True)
        self._chat_text: tk.Text = tk.Text(transcript, height=11, wrap="word", state="disabled")
        def scroll_chat(action: str, amount: str, units: Literal["units", "pages"] = "units") -> None:
            if action == "moveto":
                self._chat_text.yview_moveto(float(amount))
            else:
                self._chat_text.yview_scroll(int(amount), units)

        chat_scrollbar = ttk.Scrollbar(transcript, orient="vertical", command=scroll_chat)
        _ = self._chat_text.configure(yscrollcommand=chat_scrollbar.set)
        chat_scrollbar.pack(side="right", fill="y")
        self._chat_text.pack(fill="both", expand=True, side="left")
        self._shown_chat: tuple[tuple[ChatEntry, ...], tuple[str, ...]] = ((), ())
        self._draft: tk.StringVar = tk.StringVar(master=root)
        self._chat_entry: ttk.Entry = ttk.Entry(self._chat_tab, textvariable=self._draft)
        self._chat_entry.pack(fill="x", pady=(5, 0))
        actions = ttk.Frame(self._chat_tab)
        actions.pack(fill="x", pady=4)
        self._chat_buttons: dict[ChatAction, ttk.Button] = {}
        labels: list[tuple[ChatAction, str]] = [
            ("send", "Send"), ("sync", "Sync"), ("retry", "Retry"), ("recover", "Recover"),
        ]
        if demo:
            labels.append(("capture", "Copy demo capture"))
        for action, label in labels:
            button = ttk.Button(actions, text=label, command=self._chat_command(action))
            button.pack(side="left", padx=(0, 5))
            self._chat_buttons[action] = button
        self._chat_status: tk.StringVar = tk.StringVar(master=root)
        ttk.Label(self._chat_tab, textvariable=self._chat_status, wraplength=480).pack(anchor="w")
        _ = self._chat_entry.bind("<Return>", lambda _event: self._controller.request_chat("send"))

        self._controller: SignupController = SignupController(worker, self._render, self._copy_capture)
        _ = self._draft.trace_add("write", self._draft_changed)
        _ = self._tabs.bind("<<NotebookTabChanged>>", lambda _event: self._load_visible_chat())
        self._poll_id: str = root.after(50, self._poll)
        _ = root.protocol("WM_DELETE_WINDOW", self.close)

    def _resize_group_rows(self, event: "tk.Event[ttk.Frame]") -> None:
        rows = 3 if event.height >= 430 else 2 if event.height >= 365 else 1
        _ = self._confirmed.configure(height=rows)

    def _directory_table(self, parent: ttk.Frame, name: str, identifier: str, *, height: int) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.pack(fill="x")
        tree = ttk.Treeview(frame, columns=("name", "id"), show="headings", height=height,
                            selectmode="browse", style="Directory.Treeview")
        tree.heading("name", text=name, anchor="w")
        tree.heading("id", text=identifier, anchor="w")
        _ = tree.column("name", width=160, minwidth=115, stretch=True)
        _ = tree.column("id", width=170, minwidth=90, stretch=True)

        def scroll(action: str, amount: str, units: Literal["units", "pages"] = "units") -> None:
            if action == "moveto":
                tree.yview_moveto(float(amount))
            else:
                tree.yview_scroll(int(amount), units)

        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=scroll)
        _ = tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        tree.pack(side="left", fill="x", expand=True)
        _ = tree.bind("<Control-c>", lambda _event: self._copy_id(tree))
        return tree

    def _copy_id(self, tree: ttk.Treeview) -> None:
        selection = tree.selection()
        if selection:
            self._root.clipboard_clear()
            self._root.clipboard_append(selection[0])

    @staticmethod
    def _invitation_table(parent: ttk.Frame, title: str, peer_heading: str) -> ttk.Treeview:
        ttk.Label(parent, text=title).pack(anchor="w")
        tree = ttk.Treeview(parent, columns=("group", "peer", "status", "id"), show="headings", height=4)
        for column, label, width in (
            ("group", "Group", 110), ("peer", peer_heading, 135),
            ("status", "Status", 190), ("id", "Invitation ID", 220),
        ):
            tree.heading(column, text=label)
            _ = tree.column(column, width=width)
        tree.pack(fill="x", pady=(2, 8))
        return tree

    def _select_group(self) -> None:
        self._controller.select_group(next(iter(self._confirmed.selection()), None))

    def _select_user(self) -> None:
        self._controller.select_user(next(iter(self._users.selection()), None))

    def _invite(self) -> None:
        self._controller.invite_user()

    def _refresh_invitations(self) -> None:
        self._controller.refresh_invitations()

    def _select_invitation(self) -> None:
        selected = next(iter(self._incoming.selection()), None)
        self._controller.select_invitation(UUID(selected) if selected is not None else None)

    def _submit(self) -> None:
        self._controller.submit(self._name.get())

    def _refresh(self) -> None:
        self._controller.refresh_directory()

    def _create_group(self) -> None:
        self._controller.create_group(self._group_name.get())

    def _retry_group(self) -> None:
        selection = self._pending.selection()
        if selection:
            self._controller.retry_group_creation(selection[0])

    def _update_retry(self) -> None:
        enabled = bool(self._pending.selection()) and not self._group_busy
        _ = self._retry_button.configure(state="normal" if enabled else "disabled")

    def _complete_selected_join(self) -> None:
        selected = self._outgoing.selection()
        if selected:
            self._controller.complete_join(UUID(selected[0]))

    def _remove_selected_member(self) -> None:
        index = self._members.current()
        if 0 <= index < len(self._shown_members):
            self._controller.remove_member(self._shown_members[index])

    def _update_membership_buttons(self) -> None:
        selected = self._outgoing.selection()
        may_join = bool(selected) and selected[0] in self._ready_joins
        _ = self._join.configure(state="normal" if may_join and not self._membership_busy else "disabled")
        may_remove = self._may_remove and self._members.current() >= 0 and not self._membership_busy
        _ = self._remove_member.configure(state="normal" if may_remove else "disabled")

    def _render_membership(self, state: SignupState) -> None:
        profile = state.profile
        if profile is None:
            return
        self._membership_status.set(state.membership_status)
        self._membership_busy = state.membership_busy
        self._may_remove = any(
            group.id == state.selected_group_id and group.founder_id == profile.id for group in state.groups.confirmed
        )
        self._ready_joins = frozenset(
            str(item.invitation_id) for item in state.outgoing() if item.status in ("accepted", "claimed")
        )
        members = tuple(user_id for user_id in state.members if user_id != profile.id)
        if members != self._shown_members:
            names = state.display_names()
            _ = self._members.configure(values=tuple(
                f"{names[user_id]} ({user_id})" if user_id in names else user_id for user_id in members
            ))
            self._members.set("")
            self._shown_members = members
        _ = self._sync.configure(state="disabled" if state.membership_busy else "normal")
        self._update_membership_buttons()

    def _poll(self) -> None:
        self._controller.poll()
        self._poll_id = self._root.after(50, self._poll)

    def _render(self, state: SignupState) -> None:
        status = state.status if state.profile is None else f"Signed in as {state.profile.display_name}"
        self._status.set(status)
        if not state.show_form:
            self._form.pack_forget()
            if state.profile is not None:
                self._membership_bar.pack(fill="x", pady=(6, 0))
                self._tabs.pack(fill="both", expand=True, pady=(8, 0))
                self._render_groups(state)
                self._render_directory(state)
                self._render_invitations(state)
                self._render_membership(state)
                self._render_chat(state)
            return
        was_hidden = not self._form.winfo_manager()
        self._form.pack(fill="x", before=self._status_label)
        widget_state = "normal" if state.can_submit else "disabled"
        _ = self._name.configure(state=widget_state)
        _ = self._button.configure(state=widget_state)
        if was_hidden:
            if state.suggested_name is not None:
                self._name.delete(0, "end")
                self._name.insert(0, state.suggested_name)
            self._name.focus_set()

    def _chat_command(self, action: ChatAction) -> Callable[[], None]:
        return lambda: self._controller.request_chat(action)

    def _draft_changed(self, *_args: str) -> None:
        self._controller.edit_draft(self._draft.get())

    def _open_chat(self) -> None:
        _ = cast(str, self._tabs.select(str(self._chat_tab)))  # pyright: ignore[reportUnknownMemberType]
        self._controller.request_chat("history")

    def _load_visible_chat(self) -> None:
        selected = cast(str, self._tabs.select())  # pyright: ignore[reportUnknownMemberType]
        if selected == str(self._chat_tab):
            self._controller.request_chat("history")

    def _select_chat_group(self) -> None:
        index = self._chat_group.current()
        if 0 <= index < len(self._chat_group_ids):
            self._controller.select_group(self._chat_group_ids[index])
            self._controller.request_chat("history")

    def _copy_capture(self, value: str) -> None:
        self._root.clipboard_clear()
        self._root.clipboard_append(value)

    def _render_chat(self, state: SignupState) -> None:
        groups = state.groups.confirmed
        self._chat_group_ids = tuple(group.id for group in groups)
        _ = self._chat_group.configure(values=tuple(f"{group.name} ({group.id})" for group in groups))
        group_id, chat = state.selected_group_id, state.chat
        if group_id in self._chat_group_ids:
            _ = self._chat_group.current(self._chat_group_ids.index(group_id))
        else:
            self._chat_group.set("")
        labels = state.chat_sender_labels()
        if self._shown_chat != (chat.history, labels):
            self._shown_chat = (chat.history, labels)
            _ = self._chat_text.configure(state="normal")
            self._chat_text.delete("1.0", "end")
            for row, sender in zip(chat.history, labels, strict=True):
                pending = " (pending)" if row.index is None else ""
                self._chat_text.insert("end", f"{sender}{pending}: {row.body}\n")
            _ = self._chat_text.configure(state="disabled")
            self._chat_text.see("end")
        if self._draft.get() != chat.draft:
            self._draft.set(chat.draft)
        ready = group_id is not None and not chat.busy
        pending_row = chat.pending
        closed = pending_row is not None and pending_row.id in chat.closed_ids
        _ = self._chat_entry.configure(state="normal" if ready and pending_row is None else "disabled")
        enabled_actions: list[tuple[ChatAction, bool]] = [
            ("send", ready and pending_row is None),
            ("sync", ready),
            ("retry", ready and pending_row is not None and not closed),
            ("recover", ready and closed),
        ]
        if "capture" in self._chat_buttons:
            enabled_actions.append(("capture", ready and pending_row is None))
        for action, enabled in enabled_actions:
            _ = self._chat_buttons[action].configure(state="normal" if enabled else "disabled")
        self._chat_status.set(chat.status or (
            "Select an active group." if group_id is None else
            "Pending send. Retry to confirm the archive receipt." if pending_row is not None else ""
        ))

    def _render_groups(self, state: SignupState) -> None:
        self._group_status.set(state.group_status)
        self._group_busy = state.group_busy
        _ = self._create_button.configure(state="disabled" if state.group_busy else "normal")
        if state.groups != self._shown_groups:
            self._confirmed.delete(*self._confirmed.get_children())
            for group in state.groups.confirmed:
                _ = self._confirmed.insert("", "end", iid=group.id, values=(f"  {group.name}", f"  {group.id}"))
            if state.selected_group_id is not None:
                self._confirmed.selection_set(state.selected_group_id)
            self._pending.delete(*self._pending.get_children())
            for group in state.groups.pending:
                _ = self._pending.insert("", "end", iid=group.id, values=(f"  {group.name}", f"  {group.id}"))
            self._shown_groups = state.groups
        self._update_retry()

    def _render_directory(self, state: SignupState) -> None:
        self._directory_status.set(state.directory_status)
        _ = self._refresh_button.configure(state="disabled" if state.refreshing else "normal")
        if state.users == self._rendered_users:
            return
        self._users.delete(*self._users.get_children())
        for user in state.users:
            _ = self._users.insert("", "end", iid=user.id, values=(f"  {user.display_name}", f"  {user.id}"))
        if state.selected_user_id is not None:
            self._users.selection_set(state.selected_user_id)
        self._rendered_users = state.users

    def _render_invitations(self, state: SignupState) -> None:
        group_name = next((group.name for group in state.groups.confirmed if group.id == state.selected_group_id), None)
        self._invite_target.set(
            f"Selected group: {group_name}" if group_name is not None else "Select a group in Your groups."
        )
        can_invite = group_name is not None and state.selected_user_id is not None and not state.invitation_busy
        _ = self._invite_button.configure(state="normal" if can_invite else "disabled")
        _ = self._invitation_refresh.configure(state="disabled" if state.invitation_busy else "normal")
        self._invitation_status.set(state.invitation_status)
        decision_state = "normal" if state.can_decide() else "disabled"
        _ = self._accept.configure(state=decision_state)
        _ = self._decline.configure(state=decision_state)
        self._decision_hint.set("Waiting for group setup" if any(
            item.invitation_id == state.selected_invitation_id and item.status in ("accepted", "claimed")
            for item in state.incoming()
        ) else "")
        if state.invitations == self._shown_invitations and state.users == self._invitation_users:
            return
        names = state.display_names()
        for tree, items, incoming in (
            (self._incoming, state.incoming(), True),
            (self._outgoing, state.outgoing(), False),
        ):
            prior_selection = tree.selection()
            tree.delete(*tree.get_children())
            for item in items:
                peer = item.inviter_user_id if incoming else item.invitee_user_id
                status = item.status.capitalize()
                if incoming and item.status in ("accepted", "claimed"):
                    status += " · Waiting for group setup"
                _ = tree.insert(
                    "", "end", iid=str(item.invitation_id),
                    values=(item.group_name, names.get(peer, peer), status, str(item.invitation_id)),
                )
            if prior_selection and tree.exists(prior_selection[0]):
                tree.selection_set(prior_selection[0])
        if state.selected_invitation_id is not None and self._incoming.exists(str(state.selected_invitation_id)):
            self._incoming.selection_set(str(state.selected_invitation_id))
        self._shown_invitations = state.invitations
        self._invitation_users = state.users

    def close(self) -> None:
        self._controller.close()
        self._root.after_cancel(self._poll_id)
        self._root.destroy()
