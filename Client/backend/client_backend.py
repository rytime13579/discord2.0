"""Coordinate signup, local account restoration, and directory reads."""

from ..inspection.demo_capture import freeze
from collections import OrderedDict
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from Security.models.group_models.managed_group_state import ManagedGroupState
from Security.models.key_models.key_package import PrivateKeyPackage
from Security.models.user import User
from Security.services.group_services.group_service import GroupService
from Security.services.group_services.group_service_helpers.epoch_key_schedule import CapturedEpoch
from Security.services.group_services.group_service_helpers.group_state_codec import decode_epoch_zero, encode_epoch_zero
from Security.services.group_services.key_services.key_package_service import KeyPackageService, TrustedIdentity
from Security.services.group_services.key_services.tree_key_service import TreeKeyService

from ..networking.api_client import ApiClient, ApiHttpError, ApiMalformedResponseError
from ..models.messaging.chat import ChatEntry, ChatSync
from ..messaging.chat_service import ChatService
from ..identity.service import IdentityService
from ..membership.membership_service import MembershipService
from ..models.groups.group_summary import GroupSummary
from ..models.groups.local_group import LocalGroup
from ..models.accounts.local_identity import LocalIdentity
from ..models.groups.membership import MembershipSyncResult
from ..models.invitations.local_invitation_package import LocalInvitationPackage
from ..models.invitations.server_invitation import ServerInvitation
from ..models.invitations.types import InvitationDecision
from ..models.accounts.user_profile import UserProfile
from ..inspection.protocol_events import ProtocolFeed, epoch_event
from ..inspection.protocol_snapshot import ProtocolSnapshot, build_snapshot
from ..storage.state_store import ClientStateStore


class GroupStateMismatch(ValueError):
    """The local founder snapshot cannot represent the group."""


class ClientBackend:
    """Use caller-owned signup services and the advertised WebSocket URL."""

    def __init__(
        self,
        state_store: ClientStateStore,
        identity_service: IdentityService,
        api_client: ApiClient,
        websocket_url: str,
        demo_capture: bool = False,
        protocol_feed: ProtocolFeed | None = None,
    ) -> None:
        self._state_store: ClientStateStore = state_store
        self._identity_service: IdentityService = identity_service
        self._api_client: ApiClient = api_client
        self._websocket_url: str = websocket_url
        self._key_packages: KeyPackageService = KeyPackageService()
        self._groups: GroupService = GroupService(self._key_packages, TreeKeyService())
        self._membership: MembershipService = MembershipService(
            self._state_store, self._api_client, self._groups, self._key_packages, protocol_feed,
        )

        self._demo_capture: bool = demo_capture
        self._protocol_feed: ProtocolFeed | None = protocol_feed
        self._capture_protocol_trace: bool = protocol_feed is not None and protocol_feed.capture_ratchet_steps
        self._pending_genesis: OrderedDict[str, CapturedEpoch] = OrderedDict()
        self._chat: ChatService = ChatService(state_store, api_client, self._membership, protocol_feed)
        self._membership.before_advance = self._chat.drain_closed_epoch

    def get_registered_profile(self) -> UserProfile | None:
        identity = self._state_store.load_identity()
        if identity is None or identity.api_token is None:
            return None
        return identity.profile

    def list_users(self) -> list[UserProfile]:
        identity = self._state_store.load_identity()
        if identity is None or identity.api_token is None:
            raise ValueError("Register this client before refreshing the user directory.")
        return [
            user.profile
            for user in self._api_client.list_users(identity.api_token)
            if user.profile.id != identity.profile.id
        ]

    def list_groups(self) -> list[GroupSummary]:
        identity, _ = self._registered_identity()
        return self._state_store.list_groups(identity.profile.id)

    def list_pending_groups(self) -> list[GroupSummary]:
        identity, _ = self._registered_identity()
        return self._state_store.list_groups(identity.profile.id, status="pending")

    def create_group(self, name: str) -> GroupSummary:
        title = name.strip()
        if not title or "\x00" in title:
            raise ValueError("Group name must be nonblank and contain no NUL.")
        identity, token = self._registered_identity()
        try:
            signing_key = Ed25519PrivateKey.from_private_bytes(identity.signing_private_key)
        except ValueError:
            raise GroupStateMismatch("The saved account signing key is invalid.") from None
        founder = User(identity.profile.id, identity.profile.display_name, signing_key)
        captures: list[CapturedEpoch] = []
        state = self._groups.create_group(
            founder, title, capture_epoch=captures.append if self._capture_protocol_trace else None,
        )
        pending = LocalGroup(GroupSummary(state.group_id, state.title, founder.user_id), encode_epoch_zero(state))
        self._state_store.save_pending_group(pending)
        if captures:
            self._pending_genesis[state.group_id] = captures[0]
            if len(self._pending_genesis) > 64:
                _ = self._pending_genesis.popitem(last=False)
        return self._register_group(pending, token, state, identity.profile)

    def retry_group_creation(self, group_id: str) -> GroupSummary:
        identity, token = self._registered_identity()
        group = self._owned_group(group_id, identity)
        if group.status == "confirmed":
            return group.summary
        state = self._decode_group(group, identity)
        return self._register_group(group, token, state, identity.profile)

    def restore_group_state(self, group_id: str) -> ManagedGroupState:
        identity, _ = self._registered_identity()
        group = self._state_store.load_group(group_id)
        if group is not None and group.status == "pending" and group.summary.founder_id == identity.profile.id:
            return self._decode_group(group, identity)
        return self._membership.load(identity, group_id)[1]

    def complete_join(self, invitation_id: UUID) -> None:
        identity, token = self._registered_identity()
        self._membership.complete_join(identity, token, invitation_id)

    def remove_member(self, group_id: str, user_id: str) -> None:
        identity, token = self._registered_identity()
        self._membership.remove_member(identity, token, group_id, user_id)

    def sync_membership(self) -> MembershipSyncResult:
        identity, token = self._registered_identity()
        return self._membership.sync(identity, token)

    def group_members(self, group_id: str) -> tuple[str, ...]:
        identity, _ = self._registered_identity()
        _, _, roster = self._membership.load(identity, group_id)
        return tuple(user_id for user_id in roster if user_id is not None)

    def chat_peer_urls(self, group_id: str) -> tuple[str, ...]:
        identity, token = self._registered_identity()
        peers = set(self.group_members(group_id)) - {identity.profile.id}
        if not peers:
            return ()
        return tuple(dict.fromkeys(user.websocket_url for user in self._api_client.list_users(token)
                                  if user.profile.id in peers))

    def capture_chat(self, group_id: str) -> tuple[str, str]:
        if not self._demo_capture:
            raise ValueError("Inspector demo is disabled.")
        identity, token = self._registered_identity()
        state = self._chat.applied_state(identity, group_id)
        entries = self._api_client.transcript(token, group_id)
        if self._api_client.archive_status(token, group_id, state.epoch).active_epoch != state.epoch:
            raise ValueError("Sync the selected group before capturing.")
        cutoff = max((entry.index for entry in entries), default=0)
        capture = freeze(state, identity.profile, cutoff)
        return capture.model_dump_json(), f"Copied demo capture for {state.title} at #{cutoff}."

    def protocol_snapshot(self, group_id: str) -> ProtocolSnapshot | None:
        with self._state_store.read_transaction():
            identity = self._state_store.load_identity()
            if identity is None or identity.api_token is None:
                return None
            group = self._state_store.load_group(group_id)
            if group is None or group.status != "confirmed":
                return None
            membership = self._state_store.load_membership(group_id)
            if membership is None and group.summary.founder_id != identity.profile.id:
                return None
            if membership is not None and not membership.active:
                return None
            state, roster = self._chat.applied_state_and_roster(identity, group_id)
        return build_snapshot(state, roster, identity.profile, capture_trace=self._capture_protocol_trace)

    def chat_epoch(self, group_id: str) -> int:
        identity, _ = self._registered_identity()
        return self._membership.load(identity, group_id)[1].epoch

    def send_chat(self, group_id: str, body: str) -> ChatEntry:
        identity, token = self._registered_identity()
        return self._chat.send(identity, token, group_id, body)

    def retry_chat(self, group_id: str, message_id: UUID) -> ChatEntry:
        identity, token = self._registered_identity()
        return self._chat.retry(identity, token, group_id, message_id)

    def recover_chat(self, group_id: str, message_id: UUID) -> ChatEntry:
        identity, token = self._registered_identity()
        return self._chat.recover(identity, token, group_id, message_id)

    def sync_chat(self, group_id: str) -> ChatSync:
        identity, token = self._registered_identity()
        return self._chat.sync(identity, token, group_id)

    def chat_history(self, group_id: str) -> tuple[ChatEntry, ...]:
        identity, _ = self._registered_identity()
        return self._chat.history(identity, group_id)

    def _registered_identity(self) -> tuple[LocalIdentity, str]:
        identity = self._state_store.load_identity()
        if identity is None or identity.api_token is None:
            raise ValueError("Register this client before managing groups.")
        return identity, identity.api_token

    def _owned_group(self, group_id: str, identity: LocalIdentity) -> LocalGroup:
        group = self._state_store.load_group(group_id)
        if group is None or group.summary.founder_id != identity.profile.id:
            raise ValueError("The local group was not found for this account.")
        return group

    def _decode_group(self, group: LocalGroup, identity: LocalIdentity) -> ManagedGroupState:
        try:
            public_key = self._identity_service.public_key_bytes(identity)
            state = decode_epoch_zero(group.snapshot, public_key)
        except ValueError:
            raise GroupStateMismatch("The saved founder state is invalid for this account.") from None
        if (state.group_id, state.title) != (group.summary.id, group.summary.name):
            raise GroupStateMismatch("The saved founder state does not match the local group.")
        return state

    def _register_group(
        self, group: LocalGroup, token: str, state: ManagedGroupState, profile: UserProfile,
    ) -> GroupSummary:
        summary = group.summary
        result = self._api_client.register_group(token, summary.id, summary.name)
        if (result.group_id, result.group_name, result.founder_user_id) != (
            summary.id, summary.name, summary.founder_id,
        ):
            raise ApiMalformedResponseError(status_code=200, retry_after=None)
        if result.current_epoch != 0:
            raise GroupStateMismatch("The server group has advanced beyond the saved epoch-zero state.")
        self._state_store.confirm_group(summary.id, summary.founder_id)
        captured = self._pending_genesis.pop(summary.id, None)
        if self._protocol_feed is not None and captured is not None:
            roster = (profile.id,)
            snapshot = build_snapshot(state, roster, profile, capture_trace=True, captured_epoch=captured)
            self._protocol_feed.publish(epoch_event(
                summary.id, None, state.epoch, None, snapshot, None, roster, client_id=profile.id,
            ))
        return summary

    def invite_user(self, group_id: str, user_id: str) -> ServerInvitation:
        identity, token = self._registered_identity()
        if user_id == identity.profile.id:
            raise ValueError("You cannot invite yourself.")
        if not user_id.strip() or "\x00" in user_id:
            raise ValueError("Select a valid user to invite.")
        group = self._owned_group(group_id, identity)
        if group.status != "confirmed":
            raise ValueError("Register this group before inviting users.")

        invitation = self._api_client.create_invitation(token, group.summary.id, user_id)
        if (invitation.group_id, invitation.group_name, invitation.invitee_user_id, invitation.inviter_user_id) != (
            group.summary.id, group.summary.name, user_id, identity.profile.id,
        ):
            raise ApiMalformedResponseError(status_code=None, retry_after=None)
        return invitation

    def list_invitations(self) -> list[ServerInvitation]:
        _, token = self._registered_identity()
        return self._api_client.list_invitations(token)

    def respond_to_invitation(self, invitation_id: UUID, decision: InvitationDecision) -> ServerInvitation:
        identity, token = self._registered_identity()
        user_id = identity.profile.id
        current = self._api_client.get_invitation(token, invitation_id)
        if current.invitation_id != invitation_id:
            raise ApiMalformedResponseError(status_code=200, retry_after=None)
        if current.invitee_user_id != user_id:
            raise ValueError("Only the invitee can decide this invitation.")

        if decision == "decline":
            if current.status not in ("pending", "declined"):
                raise ApiHttpError(409, None, message="This invitation is no longer pending.")
            result = self._api_client.respond_to_invitation(token, invitation_id, decision)
        else:
            if current.status not in ("pending", "accepted", "claimed", "completed"):
                raise ApiHttpError(409, None, message="This invitation cannot be accepted.")
            saved = self._state_store.load_invitation_package(user_id, invitation_id)
            if saved is None:
                if current.status != "pending":
                    raise ValueError("This invitation was accepted without a package saved on this device.")
                saved = self._save_acceptance_package(identity, invitation_id)
            expected = TrustedIdentity(user_id.encode("utf-8"), self._identity_service.public_key_bytes(identity))
            if not self._key_packages.verify_package(saved.public_package, expected):
                raise ValueError("The saved invitation package does not match this account.")
            result = self._api_client.respond_to_invitation(token, invitation_id, decision, saved.public_package)

        if result.invitation_id != invitation_id or result.invitee_user_id != user_id:
            raise ApiMalformedResponseError(status_code=200, retry_after=None)
        return result

    def load_private_key_package(self, package_id: str) -> PrivateKeyPackage | None:
        identity, _ = self._registered_identity()
        return self._state_store.load_private_key_package(identity.profile.id, package_id)

    def _save_acceptance_package(self, identity: LocalIdentity, invitation_id: UUID) -> LocalInvitationPackage:
        try:
            signing_key = Ed25519PrivateKey.from_private_bytes(identity.signing_private_key)
        except ValueError:
            raise ValueError("The saved account signing key is invalid.") from None
        user = User(identity.profile.id, identity.profile.display_name, signing_key)
        public, = self._key_packages.generate_packages(user, user.user_id.encode("utf-8"), 1)
        return self._state_store.save_invitation_package(
            LocalInvitationPackage(user.user_id, invitation_id, public, user.private_packages[public.package_id])
        )

    def startup_display_name(self, configured_name: str) -> str:
        identity = self._state_store.load_identity()
        return identity.profile.display_name if identity is not None else configured_name

    def register(self, display_name: str) -> UserProfile:
        name = display_name.strip()
        if not name or "\x00" in name or len(name) > 255:
            raise ValueError("Display name must be nonblank, at most 255 characters, and contain no NUL.")

        identity = self._state_store.load_identity()
        if identity is None:
            profile = UserProfile(str(uuid4()), name)
            identity = self._identity_service.create_pending_identity(profile)
            self._state_store.save_pending_identity(identity)
        elif identity.profile.display_name != name:
            raise ValueError("The display name does not match this client's saved identity.")
        elif identity.api_token is not None:
            return identity.profile

        profile = identity.profile
        public_key = self._identity_service.public_key_bytes(identity)
        challenge = self._api_client.request_registration_challenge(profile.id, public_key)
        signature = self._identity_service.sign_registration_proof(
            identity, challenge.challenge_id, challenge.nonce, self._websocket_url
        )
        result = self._api_client.register(
            profile, self._websocket_url, public_key, challenge.challenge_id, signature
        )
        if (
            result.user.profile != profile
            or result.user.websocket_url != self._websocket_url
            or result.user.signing_public_key != public_key
        ):
            raise ApiMalformedResponseError(status_code=201, retry_after=None)

        self._state_store.save_registered_identity(profile.id, result.api_token)
        return profile
