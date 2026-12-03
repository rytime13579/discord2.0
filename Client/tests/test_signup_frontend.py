import tkinter as tk
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from queue import Queue
from threading import get_ident
from time import monotonic, sleep
from tkinter import ttk
from typing import cast, override
from uuid import UUID

import pytest

from Security.models.key_models.protocols.application_message import ApplicationMessage

from Client.networking.api_client import ApiHttpError, ApiTransportError
from Client.models.messaging.chat import ChatEntry, ChatSync
from Client.ui.chat_controls import ChatRequest, ChatResult
from Client.models.groups.group_summary import GroupSummary
from Client.models.groups.membership import MembershipSyncResult
from Client.models.invitations.server_invitation import ServerInvitation
from Client.models.invitations.types import InvitationDecision
from Client.models.accounts.user_profile import UserProfile
from Client.inspection.protocol_snapshot import ProtocolSnapshot
from Client.backend.prototype_backend import PrototypeBackend
from Client.ui.client_frontend import ClientFrontend
from Client.ui.signup_frontend import GroupLists, SignupController, SignupFrontend, SignupState, SignupWorker

_PROFILE = UserProfile("user-1", "Ryan Martin")
_FIRST_PEER = UserProfile("user-2", "Ryan Martin")
_NEXT_PEER = UserProfile("user-3", "Alice Chen")
_DIRECTORY_PROMPT = "Click Refresh to load available users."
_APP_TITLE = "6200 Foward-Secure Group Messaging"


class FakeBackend:
    def __init__(self, profile: UserProfile | None) -> None:
        self.profile: UserProfile | None = profile
        self.requests: Queue[str] = Queue()
        self.results: Queue[UserProfile | Exception] = Queue()
        self.refreshes: Queue[None] = Queue()
        self.directory_results: Queue[list[UserProfile] | Exception] = Queue()
        self.lifecycle: list[tuple[str, int]] = []
        self.group_lists: GroupLists = GroupLists()
        self.group_requests: Queue[tuple[str, str]] = Queue()
        self.group_results: Queue[GroupSummary | Exception] = Queue()
        self.invite_requests: Queue[tuple[str, str]] = Queue()
        self.invite_results: Queue[ServerInvitation] = Queue()
        self.invitation_refreshes: Queue[None] = Queue()
        self.invitation_results: Queue[list[ServerInvitation] | Exception] = Queue()
        self.decisions: Queue[tuple[UUID, InvitationDecision]] = Queue()
        self.decision_results: Queue[ServerInvitation | Exception] = Queue()
        self.members: dict[str, tuple[str, ...]] = {}
        self.membership_requests: Queue[tuple[str, ...]] = Queue()
        self.membership_results: Queue[MembershipSyncResult | Exception] = Queue()

    @contextmanager
    def open(self) -> Generator["FakeBackend", None, None]:
        self.lifecycle.append(("open", get_ident()))
        try:
            yield self
        finally:
            self.lifecycle.append(("close", get_ident()))

    def get_registered_profile(self) -> UserProfile | None:
        self.lifecycle.append(("restore", get_ident()))
        return self.profile

    def startup_display_name(self, configured_name: str) -> str:
        return configured_name

    def register(self, display_name: str) -> UserProfile:
        self.lifecycle.append(("register", get_ident()))
        self.requests.put(display_name)
        result = self.results.get(timeout=3)
        if isinstance(result, Exception):
            raise result
        return result

    def list_users(self) -> list[UserProfile]:
        self.lifecycle.append(("refresh", get_ident()))
        self.refreshes.put(None)
        result = self.directory_results.get(timeout=3)
        if isinstance(result, Exception):
            raise result
        return result


    def list_groups(self) -> list[GroupSummary]:
        return list(self.group_lists.confirmed)

    def list_pending_groups(self) -> list[GroupSummary]:
        return list(self.group_lists.pending)

    def create_group(self, name: str) -> GroupSummary:
        self.group_requests.put(("create", name))
        return self._group_result()

    def retry_group_creation(self, group_id: str) -> GroupSummary:
        self.group_requests.put(("retry", group_id))
        return self._group_result()

    def _group_result(self) -> GroupSummary:
        result = self.group_results.get(timeout=3)
        if isinstance(result, Exception):
            raise result
        return result


    def invite_user(self, group_id: str, user_id: str) -> ServerInvitation:
        self.invite_requests.put((group_id, user_id))
        return self.invite_results.get(timeout=3)

    def list_invitations(self) -> list[ServerInvitation]:
        self.invitation_refreshes.put(None)
        result = self.invitation_results.get(timeout=3)
        if isinstance(result, Exception):
            raise result
        return result


    def respond_to_invitation(self, invitation_id: UUID, decision: InvitationDecision) -> ServerInvitation:
        self.decisions.put((invitation_id, decision))
        result = self.decision_results.get(timeout=3)
        if isinstance(result, Exception):
            raise result
        return result


    def complete_join(self, invitation_id: UUID) -> None:
        self.membership_requests.put(("join", str(invitation_id)))
        _ = self._membership_result()

    def remove_member(self, group_id: str, user_id: str) -> None:
        self.membership_requests.put(("remove", group_id, user_id))
        _ = self._membership_result()

    def sync_membership(self) -> MembershipSyncResult:
        self.membership_requests.put(("sync",))
        return self._membership_result()

    def _membership_result(self) -> MembershipSyncResult:
        result = self.membership_results.get(timeout=3)
        if isinstance(result, Exception):
            raise result
        return result

    def group_members(self, group_id: str) -> tuple[str, ...]:
        return self.members.get(group_id, ())


    def chat_history(self, group_id: str) -> tuple[ChatEntry, ...]:
        _ = group_id
        return ()

    def send_chat(self, group_id: str, body: str) -> ChatEntry:
        raise AssertionError((group_id, body))

    def retry_chat(self, group_id: str, message_id: UUID) -> ChatEntry:
        raise AssertionError((group_id, message_id))

    def recover_chat(self, group_id: str, message_id: UUID) -> ChatEntry:
        raise AssertionError((group_id, message_id))

    def sync_chat(self, group_id: str) -> ChatSync:
        raise AssertionError(group_id)

    def chat_peer_urls(self, group_id: str) -> tuple[str, ...]:
        _ = group_id
        return ()

    def capture_chat(self, group_id: str) -> tuple[str, str]:
        return "{}", f"Copied {group_id}."

    def chat_epoch(self, group_id: str) -> int:
        raise AssertionError(group_id)

    def protocol_snapshot(self, group_id: str) -> ProtocolSnapshot | None:
        raise AssertionError(group_id)


@contextmanager
def _start(
    backend: FakeBackend,
) -> Generator[tuple[SignupController, SignupWorker, list[SignupState]], None, None]:
    states: list[SignupState] = []
    worker = SignupWorker(backend.open)
    controller = SignupController(worker, states.append)
    try:
        yield controller, worker, states
    finally:
        controller.close()
        worker.join()


def _poll_next(controller: SignupController, states: list[SignupState]) -> SignupState:
    count = len(states)
    deadline = monotonic() + 3
    while monotonic() < deadline:
        controller.poll()
        if len(states) > count:
            return states[-1]
        sleep(0.005)
    pytest.fail("The worker did not deliver a UI state.")


def _tk_window() -> tk.Tk:
    try:
        root = tk.Tk()
    except tk.TclError as error:
        pytest.skip(f"Tk display unavailable: {error}")
    root.withdraw()
    return root


def _has_branding(frame: tk.Misc) -> bool:
    return any(isinstance(child, ttk.Label) and cast(str, child.cget("text")) == _APP_TITLE
               for child in frame.winfo_children())


def test_prototype_window_uses_app_title_in_signup_and_chat() -> None:
    root = _tk_window()
    try:
        frontend = ClientFrontend(root, PrototypeBackend(root.after))
        assert root.title() == _APP_TITLE
        assert _has_branding(frontend.signup)
        assert _has_branding(frontend.chat.winfo_children()[0])
    finally:
        root.destroy()


def test_real_window_keeps_exact_app_title_after_sign_in() -> None:
    root = _tk_window()
    worker = SignupWorker(FakeBackend(_PROFILE).open)
    frontend = SignupFrontend(root, worker)
    try:
        assert root.title() == _APP_TITLE
        assert _has_branding(root.winfo_children()[0])
        status = frontend._status  # pyright: ignore[reportPrivateUsage] -- wait for the signed-in view
        deadline = monotonic() + 3
        while monotonic() < deadline and not status.get().startswith("Signed in"):
            root.update()
            sleep(0.01)
        assert status.get() == f"Signed in as {_PROFILE.display_name}"
        assert root.title() == _APP_TITLE
    finally:
        frontend.close()
        worker.join()


@pytest.mark.parametrize("profile", [None, _PROFILE])
def test_startup_shows_signup_or_the_restored_account(profile: UserProfile | None) -> None:
    backend = FakeBackend(profile)
    with _start(backend) as (controller, _, states):
        assert states[-1] == SignupState(status="Checking local account…")
        state = _poll_next(controller, states)
        if profile is None:
            assert state == SignupState(show_form=True, can_submit=True)
        else:
            assert state == SignupState(profile=profile, directory_status=_DIRECTORY_PROMPT)
    assert backend.requests.empty()
    assert backend.refreshes.empty()


def test_one_submission_switches_to_signed_in_and_worker_owns_lifecycle() -> None:
    backend = FakeBackend(None)
    ui_thread = get_ident()
    with _start(backend) as (controller, _, states):
        _ = _poll_next(controller, states)
        controller.submit("Ryan Martin")
        assert backend.requests.get(timeout=3) == "Ryan Martin"
        controller.submit("Second submission")
        assert states[-1] == SignupState(status="Creating account…", show_form=True)
        backend.results.put(_PROFILE)
        assert _poll_next(controller, states) == SignupState(profile=_PROFILE, directory_status=_DIRECTORY_PROMPT)

    assert backend.requests.empty()
    assert [event for event, _thread in backend.lifecycle] == ["open", "restore", "register", "close"]
    worker_threads = {thread for _event, thread in backend.lifecycle}
    assert len(worker_threads) == 1
    assert ui_thread not in worker_threads


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (ApiTransportError(timed_out=False), "Could not connect to the signup server."),
        (ApiHttpError(404, None), "Public signup is unavailable."),
        (ApiHttpError(409, None), "This account already exists on the server."),
        (ApiHttpError(429, "untrusted response content"), "Too many signup attempts. Wait before trying again."),
        (RuntimeError("private response"), "Could not complete signup."),
    ],
)
def test_failure_keeps_form_usable_and_allows_retry(error: Exception, message: str) -> None:
    backend = FakeBackend(None)
    entered_name = "  Ryan Martin  "
    with _start(backend) as (controller, _, states):
        _ = _poll_next(controller, states)
        controller.submit(entered_name)
        assert backend.requests.get(timeout=3) == entered_name
        backend.results.put(error)
        assert _poll_next(controller, states) == SignupState(status=message, show_form=True, can_submit=True)
        controller.submit(entered_name)
        assert backend.requests.get(timeout=3) == entered_name
        backend.results.put(_PROFILE)
        assert _poll_next(controller, states) == SignupState(profile=_PROFILE, directory_status=_DIRECTORY_PROMPT)


def test_close_ignores_an_in_flight_result_and_closes_the_worker() -> None:
    backend = FakeBackend(None)
    with _start(backend) as (controller, worker, states):
        _ = _poll_next(controller, states)
        controller.submit("Ryan Martin")
        assert backend.requests.get(timeout=3) == "Ryan Martin"
        controller.close()
        backend.results.put(_PROFILE)
        worker.join()
        before = list(states)
        controller.poll()
        assert states == before
        assert backend.lifecycle[-1][0] == "close"


def test_refresh_is_manual_ignores_duplicates_and_replaces_users() -> None:
    backend = FakeBackend(_PROFILE)
    with _start(backend) as (controller, _, states):
        assert _poll_next(controller, states).directory_status == _DIRECTORY_PROMPT
        assert backend.refreshes.empty()
        controller.refresh_directory()
        backend.refreshes.get(timeout=3)
        controller.refresh_directory()
        assert states[-1].refreshing
        backend.directory_results.put([_FIRST_PEER])
        state = _poll_next(controller, states)
        assert state.users == (_FIRST_PEER,)
        assert not state.refreshing

        controller.refresh_directory()
        backend.refreshes.get(timeout=3)
        assert states[-1].users == (_FIRST_PEER,)
        backend.directory_results.put([_NEXT_PEER])
        assert _poll_next(controller, states).users == (_NEXT_PEER,)

        controller.refresh_directory()
        backend.refreshes.get(timeout=3)
        backend.directory_results.put([])
        state = _poll_next(controller, states)
        assert state.users == ()
        assert state.directory_status == "No other users are registered."
    assert [event for event, _ in backend.lifecycle].count("refresh") == 3


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (ApiHttpError(401, None), "The server rejected this client's saved credentials."),
        (ApiTransportError(timed_out=False), "Could not reach the server. Try Refresh again."),
    ],
)
def test_failed_refresh_preserves_users_and_allows_retry(error: Exception, message: str) -> None:
    backend = FakeBackend(_PROFILE)
    with _start(backend) as (controller, _, states):
        _ = _poll_next(controller, states)
        controller.refresh_directory()
        backend.refreshes.get(timeout=3)
        backend.directory_results.put([_FIRST_PEER])
        _ = _poll_next(controller, states)

        controller.refresh_directory()
        backend.refreshes.get(timeout=3)
        backend.directory_results.put(error)
        state = _poll_next(controller, states)
        assert state.profile == _PROFILE
        assert state.users == (_FIRST_PEER,)
        assert state.directory_status == message
        assert not state.refreshing

        controller.refresh_directory()
        backend.refreshes.get(timeout=3)
        backend.directory_results.put([_NEXT_PEER])
        assert _poll_next(controller, states).users == (_NEXT_PEER,)


def test_close_ignores_late_refresh_result() -> None:
    backend = FakeBackend(_PROFILE)
    with _start(backend) as (controller, worker, states):
        _ = _poll_next(controller, states)
        controller.refresh_directory()
        backend.refreshes.get(timeout=3)
        controller.close()
        backend.directory_results.put([_FIRST_PEER])
        worker.join()
        before = list(states)
        controller.poll()
        assert states == before
        assert backend.lifecycle[-1][0] == "close"


def test_groups_load_locally_and_create_or_retry_once() -> None:
    backend = FakeBackend(_PROFILE)
    visible = GroupSummary("old", "Existing group", _PROFILE.id)
    pending = GroupSummary("saved", "Same name", _PROFILE.id)
    backend.group_lists = GroupLists((visible,), (pending,))
    with _start(backend) as (controller, _, states):
        assert _poll_next(controller, states).groups == backend.group_lists
        assert backend.refreshes.empty()
        controller.create_group("Another group")
        assert backend.group_requests.get(timeout=3) == ("create", "Another group")
        controller.retry_group_creation(pending.id)
        assert states[-1].group_busy
        backend.group_results.put(ApiTransportError(timed_out=True))
        state = _poll_next(controller, states)
        assert not state.group_busy
        assert state.groups == backend.group_lists
        assert "Retry the pending group" in state.group_status

        controller.retry_group_creation("not-a-saved-id")
        controller.retry_group_creation(pending.id)
        assert backend.group_requests.get(timeout=3) == ("retry", pending.id)
        controller.create_group("Duplicate click")
        backend.group_lists = GroupLists((visible, pending), ())
        backend.group_results.put(pending)
        state = _poll_next(controller, states)
        assert not state.group_busy
        assert state.groups == backend.group_lists
        assert state.group_status == "Group registered."
    assert backend.group_requests.empty()


def test_group_lists_load_after_signup_and_ignore_results_after_close() -> None:
    backend = FakeBackend(None)
    visible = GroupSummary("old", "Existing group", _PROFILE.id)
    backend.group_lists = GroupLists((visible,), ())
    with _start(backend) as (controller, worker, states):
        assert _poll_next(controller, states).show_form
        controller.submit(_PROFILE.display_name)
        assert backend.requests.get(timeout=3) == _PROFILE.display_name
        backend.results.put(_PROFILE)
        assert _poll_next(controller, states).groups.confirmed == (visible,)
        controller.create_group("New")
        assert backend.group_requests.get(timeout=3) == ("create", "New")
        controller.close()
        backend.group_results.put(visible)
        worker.join()
        before = list(states)
        controller.poll()
        assert states == before


def _server_invitation(*, incoming: bool) -> ServerInvitation:
    timestamp = datetime(2026, 11, 28, tzinfo=UTC)
    inviter, invitee = ("unknown-user", _PROFILE.id) if incoming else (_PROFILE.id, _FIRST_PEER.id)
    return ServerInvitation(
        UUID(int=1 if incoming else 2), "group-2", "Same title", inviter, invitee, "pending", timestamp, timestamp,
    )


def test_invitations_use_selected_ids_and_update_existing_row() -> None:
    backend = FakeBackend(_PROFILE)
    groups = (
        GroupSummary("group-1", "Same title", _PROFILE.id),
        GroupSummary("group-2", "Same title", _PROFILE.id),
    )
    backend.group_lists = GroupLists(groups, ())
    pending = _server_invitation(incoming=False)
    with _start(backend) as (controller, _, states):
        _ = _poll_next(controller, states)
        assert backend.invitation_refreshes.empty()
        controller.select_group("group-2")
        controller.select_user(_FIRST_PEER.id)
        controller.invite_user()
        assert backend.invite_requests.empty()

        controller.refresh_directory()
        backend.refreshes.get(timeout=3)
        backend.directory_results.put([_FIRST_PEER, UserProfile("same-name", _FIRST_PEER.display_name)])
        _ = _poll_next(controller, states)
        controller.select_user(_FIRST_PEER.id)
        controller.invite_user()
        assert backend.invite_requests.get(timeout=3) == ("group-2", _FIRST_PEER.id)
        controller.invite_user()
        controller.refresh_invitations()
        assert states[-1].invitation_busy
        backend.invite_results.put(pending)
        assert _poll_next(controller, states).outgoing() == (pending,)

        accepted = replace(pending, status="accepted")
        controller.invite_user()
        assert backend.invite_requests.get(timeout=3) == ("group-2", _FIRST_PEER.id)
        backend.invite_results.put(accepted)
        state = _poll_next(controller, states)
        assert state.outgoing() == (accepted,)
        assert state.incoming() == ()
        assert state.invitation_status == "Invitation status: accepted."
    assert backend.invite_requests.empty()
    assert backend.invitation_refreshes.empty()


def test_refresh_classifies_invitations_preserves_rows_on_failure_and_ignores_late_results() -> None:
    backend = FakeBackend(_PROFILE)
    incoming = _server_invitation(incoming=True)
    outgoing = _server_invitation(incoming=False)
    with _start(backend) as (controller, worker, states):
        _ = _poll_next(controller, states)
        assert backend.invitation_refreshes.empty()
        controller.refresh_invitations()
        backend.invitation_refreshes.get(timeout=3)
        controller.refresh_invitations()
        backend.invitation_results.put([incoming, outgoing])
        state = _poll_next(controller, states)
        assert state.incoming() == (incoming,)
        assert state.outgoing() == (outgoing,)
        assert state.users == ()

        controller.refresh_invitations()
        backend.invitation_refreshes.get(timeout=3)
        backend.invitation_results.put(ApiTransportError(timed_out=True))
        state = _poll_next(controller, states)
        assert state.invitations == (incoming, outgoing)
        assert "Could not reach" in state.invitation_status
        assert not state.invitation_busy

        controller.refresh_invitations()
        backend.invitation_refreshes.get(timeout=3)
        controller.close()
        backend.invitation_results.put([])
        worker.join()
        before = list(states)
        controller.poll()
        assert states == before
    assert backend.invitation_refreshes.empty()


def test_only_pending_incoming_rows_can_be_decided_and_accept_waits_for_setup() -> None:
    backend = FakeBackend(_PROFILE)
    incoming = _server_invitation(incoming=True)
    outgoing = _server_invitation(incoming=False)
    declined = replace(incoming, invitation_id=UUID(int=3), status="declined")
    with _start(backend) as (controller, _, states):
        _ = _poll_next(controller, states)
        controller.refresh_invitations()
        backend.invitation_refreshes.get(timeout=3)
        backend.invitation_results.put([incoming, outgoing, declined])
        _ = _poll_next(controller, states)

        controller.select_invitation(outgoing.invitation_id)
        assert not states[-1].can_decide()
        controller.select_invitation(declined.invitation_id)
        assert not states[-1].can_decide()
        controller.respond_to_invitation("accept")
        assert backend.decisions.empty()

        controller.select_invitation(incoming.invitation_id)
        assert states[-1].can_decide()
        controller.respond_to_invitation("accept")
        assert backend.decisions.get(timeout=3) == (incoming.invitation_id, "accept")
        controller.respond_to_invitation("decline")
        assert not states[-1].can_decide()
        accepted = replace(incoming, status="claimed")
        backend.decision_results.put(accepted)
        state = _poll_next(controller, states)
        assert state.incoming() == (accepted, declined)
        assert state.outgoing() == (outgoing,)
        assert "claimed" in state.invitation_status
        assert "Waiting for group setup" in state.invitation_status
        assert state.groups.confirmed == ()
        assert not state.can_decide()
    assert backend.decisions.empty()


def test_failed_decision_requires_successful_refresh_before_retry() -> None:
    backend = FakeBackend(_PROFILE)
    pending = _server_invitation(incoming=True)
    with _start(backend) as (controller, _, states):
        _ = _poll_next(controller, states)
        controller.refresh_invitations()
        backend.invitation_refreshes.get(timeout=3)
        backend.invitation_results.put([pending])
        _ = _poll_next(controller, states)
        controller.select_invitation(pending.invitation_id)
        controller.respond_to_invitation("decline")
        assert backend.decisions.get(timeout=3) == (pending.invitation_id, "decline")
        backend.decision_results.put(ApiTransportError(timed_out=True))
        failed = _poll_next(controller, states)
        assert failed.incoming() == (pending,)
        assert not failed.can_decide()
        assert "Refresh invitations" in failed.invitation_status

        controller.refresh_invitations()
        backend.invitation_refreshes.get(timeout=3)
        backend.invitation_results.put(ApiTransportError(timed_out=True))
        assert not _poll_next(controller, states).can_decide()
        controller.respond_to_invitation("decline")
        assert backend.decisions.empty()

        controller.refresh_invitations()
        backend.invitation_refreshes.get(timeout=3)
        backend.invitation_results.put([pending])
        assert _poll_next(controller, states).can_decide()
        controller.respond_to_invitation("decline")
        assert backend.decisions.get(timeout=3) == (pending.invitation_id, "decline")
        declined = replace(pending, status="declined")
        backend.decision_results.put(declined)
        assert _poll_next(controller, states).incoming() == (declined,)


def test_late_decision_result_is_ignored_after_close() -> None:
    backend = FakeBackend(_PROFILE)
    pending = _server_invitation(incoming=True)
    with _start(backend) as (controller, worker, states):
        _ = _poll_next(controller, states)
        controller.refresh_invitations()
        backend.invitation_refreshes.get(timeout=3)
        backend.invitation_results.put([pending])
        _ = _poll_next(controller, states)
        controller.select_invitation(pending.invitation_id)
        controller.respond_to_invitation("accept")
        assert backend.decisions.get(timeout=3) == (pending.invitation_id, "accept")
        controller.close()
        backend.decision_results.put(replace(pending, status="accepted"))
        worker.join()
        count = len(states)
        controller.poll()
        assert len(states) == count



def test_membership_actions_apply_worker_results_once() -> None:
    backend = FakeBackend(_PROFILE)
    accepted = replace(_server_invitation(incoming=False), status="accepted")
    group = GroupSummary(accepted.group_id, accepted.group_name, _PROFILE.id)
    backend.group_lists = GroupLists(confirmed=(group,))
    backend.members[group.id] = (_PROFILE.id,)

    with _start(backend) as (controller, _, states):
        _ = _poll_next(controller, states)
        assert backend.membership_requests.empty()
        controller.select_group(group.id)
        assert _poll_next(controller, states).members == (_PROFILE.id,)
        controller.refresh_invitations()
        backend.invitation_results.put([accepted])
        _ = _poll_next(controller, states)

        controller.complete_join(accepted.invitation_id)
        controller.complete_join(accepted.invitation_id)
        assert backend.membership_requests.get(timeout=3) == ("join", str(accepted.invitation_id))
        assert states[-1].membership_busy
        backend.members[group.id] = (_PROFILE.id, accepted.invitee_user_id)
        backend.invitation_results.put([replace(accepted, status="completed", joined_epoch=1)])
        backend.membership_results.put(MembershipSyncResult(1, 0))
        joined = _poll_next(controller, states)
        assert not joined.membership_busy
        assert joined.outgoing()[0].status == "completed"
        assert joined.members == (_PROFILE.id, accepted.invitee_user_id)

        controller.remove_member(accepted.invitee_user_id)
        controller.sync_membership()
        assert backend.membership_requests.get(timeout=3) == ("remove", group.id, accepted.invitee_user_id)
        backend.membership_results.put(ApiTransportError(timed_out=True))
        failed = _poll_next(controller, states)
        assert failed.members == joined.members
        assert "Use Sync membership" in failed.membership_status

        controller.sync_membership()
        assert backend.membership_requests.get(timeout=3) == ("sync",)
        backend.members[group.id] = (_PROFILE.id,)
        backend.membership_results.put(MembershipSyncResult(1, 0))
        assert _poll_next(controller, states).members == (_PROFILE.id,)
        assert backend.membership_requests.empty()


class ConversationBackend(FakeBackend):
    def __init__(self) -> None:
        super().__init__(_PROFILE)
        self.group_lists: GroupLists = GroupLists(confirmed=(
            GroupSummary("one", "First", _PROFILE.id), GroupSummary("two", "Second", _PROFILE.id),
        ))
        self.history: dict[str, tuple[ChatEntry, ...]] = {}
        self.chat_calls: Queue[tuple[str, str]] = Queue()
        self.chat_responses: Queue[tuple[ChatEntry | Exception, ChatEntry | None]] = Queue()

    @override
    def chat_history(self, group_id: str) -> tuple[ChatEntry, ...]:
        return self.history.get(group_id, ())

    def _operation(self, group_id: str, action: str) -> ChatEntry:
        self.chat_calls.put((group_id, action))
        result, stored = self.chat_responses.get(timeout=3)
        if stored is not None:
            self.history[group_id] = (stored,)
        if isinstance(result, Exception):
            raise result
        return result

    @override
    def send_chat(self, group_id: str, body: str) -> ChatEntry:
        return self._operation(group_id, body)

    @override
    def retry_chat(self, group_id: str, message_id: UUID) -> ChatEntry:
        return self._operation(group_id, f"retry:{message_id}")

    @override
    def recover_chat(self, group_id: str, message_id: UUID) -> ChatEntry:
        return self._operation(group_id, f"recover:{message_id}")


def test_chat_labels_resolve_loaded_and_live_senders_without_changing_ids() -> None:
    backend = ConversationBackend()
    first = UserProfile("peer-1", "Alex")
    second = UserProfile("peer-2", "Alex")
    packet = ApplicationMessage("one", 1, b"", b"")
    loaded = ChatEntry(UUID(int=1), packet, first.id, "Loaded message", 1)
    received = ChatEntry(UUID(int=2), packet, second.id, "Live message", 2)
    own = ChatEntry(UUID(int=3), packet, _PROFILE.id, "My message", 3)
    backend.history["one"] = (loaded, own)

    with _start(backend) as (controller, worker, states):
        _ = _poll_next(controller, states)
        controller.refresh_directory()
        backend.refreshes.get(timeout=3)
        backend.directory_results.put([first])
        _ = _poll_next(controller, states)

        controller.select_group("one")
        controller.request_chat("history")
        state = _poll_next(controller, states)
        assert state.chat_sender_labels() == ("Alex", _PROFILE.display_name)

        history = (loaded, received, own)
        worker.results.put(ChatResult(ChatRequest("one", "live"), history, "Up to date."))
        state = _poll_next(controller, states)
        assert state.chat_sender_labels() == ("Alex", "Unknown sender", _PROFILE.display_name)
        assert [row.sender for row in state.chat.history] == [first.id, second.id, _PROFILE.id]
        backend.refreshes.get(timeout=3)
        backend.directory_results.put([first, second])
        state = _poll_next(controller, states)
        assert state.chat_sender_labels() == ("Alex", "Alex", _PROFILE.display_name)
        assert state.chat.history == history
        assert [row.sender for row in state.chat.history] == [first.id, second.id, _PROFILE.id]


def test_chat_results_stay_with_their_group_and_stop_after_close() -> None:
    backend = ConversationBackend()
    with _start(backend) as (controller, worker, states):
        _ = _poll_next(controller, states)
        controller.select_group("one")
        controller.edit_draft("first group")
        controller.request_chat("send")
        assert backend.chat_calls.get(timeout=3) == ("one", "first group")
        controller.poll()  # Drain the first group roster result while its send is blocked.
        controller.select_group("two")
        controller.edit_draft("second draft")
        message = ChatEntry(UUID(int=1), ApplicationMessage("one", 1, b"", b""), _PROFILE.id, "first group", 1)
        backend.chat_responses.put((message, message))
        result = worker.results.get(timeout=3)
        assert isinstance(result, ChatResult)
        worker.results.put(result)
        # The second group’s roster can already be queued ahead of the send result.
        controller.poll()
        controller.poll()
        assert states[-1].selected_group_id == "two" and states[-1].chat.history == ()
        controller.select_group("one")
        assert states[-1].chat.history == (message,) and not states[-1].chat.draft
        controller.select_group("two")
        assert states[-1].chat.draft == "second draft"
        controller.request_chat("send")
        assert backend.chat_calls.get(timeout=3) == ("two", "second draft")
        controller.close()
        backend.chat_responses.put((ApiTransportError(timed_out=True), None))
        worker.join()
        count = len(states)
        controller.poll()
        assert len(states) == count


def test_chat_keeps_unstored_draft_and_recovers_closed_outbox() -> None:
    backend = ConversationBackend()
    with _start(backend) as (controller, _, states):
        _ = _poll_next(controller, states)
        controller.select_group("one")
        controller.edit_draft("hello")
        controller.request_chat("send")
        assert backend.chat_calls.get(timeout=3) == ("one", "hello")
        backend.chat_responses.put((ApiTransportError(timed_out=True), None))
        assert _poll_next(controller, states).chat.draft == "hello"

        controller.request_chat("send")
        assert backend.chat_calls.get(timeout=3) == ("one", "hello")
        pending = ChatEntry(UUID(int=1), ApplicationMessage("one", 1, b"", b""), _PROFILE.id, "hello", None)
        backend.chat_responses.put((ApiTransportError(timed_out=True), pending))
        chat = _poll_next(controller, states).chat
        assert not chat.draft and chat.pending == pending
        controller.request_chat("recover")
        assert backend.chat_calls.empty()

        controller.request_chat("retry")
        assert backend.chat_calls.get(timeout=3) == ("one", f"retry:{pending.id}")
        backend.chat_responses.put((ApiHttpError(409, None, archive_rejection="epoch-closed"), None))
        assert _poll_next(controller, states).chat.closed_ids == {pending.id}
        controller.request_chat("recover")
        assert backend.chat_calls.get(timeout=3) == ("one", f"recover:{pending.id}")
        recovered = replace(pending, id=UUID(int=2), index=8, replaces=pending.id)
        backend.chat_responses.put((recovered, recovered))
        chat = _poll_next(controller, states).chat
        assert chat.history == (recovered,) and chat.pending is None and not chat.closed_ids
