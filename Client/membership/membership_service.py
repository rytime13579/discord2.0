"""Stage founder operations and apply the durable membership inbox."""

from collections import OrderedDict
from collections.abc import Callable
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from Security.models.group_models.managed_group_state import ManagedGroupState
from Security.models.user import User
from Security.services.group_services.group_service import GroupService
from Security.services.group_services.group_service_helpers.epoch_key_schedule import CapturedEpoch
from Security.services.group_services.group_service_helpers.group_state_codec import decode_epoch_zero
from Security.services.group_services.group_service_helpers.welcome_service import WelcomeService
from Security.services.group_services.key_services.key_package_service import KeyPackageService, TrustedIdentity

from ..networking.api_client import ApiClient, ApiClientError
from .membership_codec import decode_commit, decode_state, decode_welcome, encode_commit, encode_state, encode_welcome
from ..models.groups.local_group import LocalGroup
from ..models.accounts.local_identity import LocalIdentity
from ..models.groups.membership import (
    AppliedMembership, LeafRoster, MembershipArtifact, MembershipDelivery, MembershipPublication,
    MembershipSyncResult, StagedMembership,
)
from ..inspection.protocol_events import ProtocolFeed, epoch_event
from ..inspection.protocol_snapshot import build_snapshot
from ..storage.state_store import ClientStateStore


class MembershipService:
    def __init__(self, store: ClientStateStore, api: ApiClient, groups: GroupService, packages: KeyPackageService,
                 protocol_feed: ProtocolFeed | None = None) -> None:
        self._store: ClientStateStore = store
        self._api: ApiClient = api
        self._groups: GroupService = groups
        self._packages: KeyPackageService = packages
        self._protocol_feed: ProtocolFeed | None = protocol_feed
        self._capture_trace: bool = protocol_feed is not None and protocol_feed.capture_ratchet_steps
        self._staged_epochs: OrderedDict[UUID, CapturedEpoch] = OrderedDict()
        self.before_advance: Callable[[LocalIdentity, str, str], ManagedGroupState] | None = None

    def rotate(self, identity: LocalIdentity, token: str, state: ManagedGroupState, roster: LeafRoster) -> None:
        if self._store.load_staged_membership(state.group_id) is not None:
            raise ValueError("A membership publication is already staged. Sync before rotating.")
        captures: list[CapturedEpoch] = []
        result = self._groups.rotate_epoch(self._user(identity), state,
                                           capture_epoch=captures.append if self._capture_trace else None)
        payload = encode_commit(result.commit)
        peers = [peer for peer in roster[1:] if peer is not None] or [identity.profile.id]
        deliveries = tuple(MembershipArtifact(uuid4(), peer, "rotation", payload) for peer in peers)
        publication = MembershipPublication(state.group_id, result.state.epoch, roster, None, deliveries)
        self._stage_and_publish(identity, token, publication, result.state, captures)

    @staticmethod
    def _user(identity: LocalIdentity) -> User:
        try:
            key = Ed25519PrivateKey.from_private_bytes(identity.signing_private_key)
        except ValueError:
            raise ValueError("The saved account signing key is invalid.") from None
        return User(identity.profile.id, identity.profile.display_name, key)

    def load(self, identity: LocalIdentity, group_id: str) -> tuple[LocalGroup, ManagedGroupState, LeafRoster]:
        group = self._store.load_group(group_id)
        if group is None or group.status != "confirmed":
            raise ValueError("The group has no applied local state.")
        user = self._user(identity)
        signing_key = user.signing_key.public_key().public_bytes_raw()
        applied = self._store.load_membership(group_id)
        if applied is None:
            if group.summary.founder_id != user.user_id:
                raise ValueError("The group has no applied local state.")
            state = decode_epoch_zero(group.snapshot, signing_key)
            roster: LeafRoster = (user.user_id,)
        else:
            if not applied.active:
                raise ValueError("You are no longer a member of this group.")
            state, roster = decode_state(group.snapshot)
            if state.epoch != applied.epoch or roster != applied.roster:
                raise ValueError("The saved group epoch or roster does not match.")
        if (
            state.group_id != group_id or state.title != group.summary.name or roster[0] != group.summary.founder_id
            or roster[state.own_leaf_index] != user.user_id
            or state.require_active_signing_key(state.own_leaf_index) != signing_key
        ):
            raise ValueError("The saved membership does not match this account or group.")
        return group, state, roster

    def complete_join(self, identity: LocalIdentity, token: str, invitation_id: UUID) -> None:
        invitation = self._api.get_invitation(token, invitation_id)
        if invitation.invitation_id != invitation_id or invitation.inviter_user_id != identity.profile.id:
            raise ValueError("Select one of your outgoing invitations.")
        group, state, roster = self.load(identity, invitation.group_id)
        staged = self._store.load_staged_membership(group.summary.id)
        if staged is not None:
            if staged.publication.invitation_id != invitation_id:
                raise ValueError("Sync the existing membership operation first.")
            self._publish(identity, token, staged)
            return
        if invitation.status == "completed" and invitation.invitee_user_id in roster:
            return
        if invitation.group_name != group.summary.name or invitation.status not in ("accepted", "claimed"):
            raise ValueError("The invitation is not ready to complete.")
        if invitation.invitee_user_id in roster:
            raise ValueError("The invitee is already a member.")
        public = self._api.claim_invitation(token, invitation_id)
        invitee = self._trusted_identity(invitation.invitee_user_id, self._directory(token))
        if not self._packages.verify_package(public, invitee):
            raise ValueError("The approved package does not match the invitee's directory identity.")
        captures: list[CapturedEpoch] = []
        result = self._groups.add_member(self._user(identity), state, public, invitee,
                                        capture_epoch=captures.append if self._capture_trace else None)
        commit = encode_commit(result.commit)
        deliveries = [MembershipArtifact(uuid4(), invitation.invitee_user_id, "welcome", encode_welcome(result.welcome))]
        deliveries.extend(
            MembershipArtifact(uuid4(), user_id, "commit", commit)
            for user_id in roster if user_id is not None and user_id != identity.profile.id
        )
        next_roster = (*roster, invitation.invitee_user_id)
        publication = MembershipPublication(state.group_id, result.state.epoch, next_roster, invitation_id, tuple(deliveries))
        self._stage_and_publish(identity, token, publication, result.state, captures)

    def remove_member(self, identity: LocalIdentity, token: str, group_id: str, user_id: str) -> None:
        group, state, roster = self.load(identity, group_id)
        if group.summary.founder_id != identity.profile.id or user_id == identity.profile.id:
            raise ValueError("Only the founder can remove another member.")
        staged = self._store.load_staged_membership(group_id)
        if staged is not None:
            if not any(item.kind == "removed" and item.recipient_user_id == user_id
                       for item in staged.publication.deliveries):
                raise ValueError("Sync the existing membership operation first.")
            self._publish(identity, token, staged)
            return
        if user_id not in roster:
            raise ValueError("The selected user is not an active member.")
        captures: list[CapturedEpoch] = []
        result = self._groups.remove_member(self._user(identity), state, roster.index(user_id),
                                           capture_epoch=captures.append if self._capture_trace else None)
        next_roster = tuple(None if peer == user_id else peer for peer in roster)
        commit = encode_commit(result.commit)
        deliveries = [MembershipArtifact(uuid4(), user_id, "removed", b"")]
        deliveries.extend(
            MembershipArtifact(uuid4(), peer, "commit", commit)
            for peer in next_roster if peer is not None and peer != identity.profile.id
        )
        publication = MembershipPublication(group_id, result.state.epoch, next_roster, None, tuple(deliveries))
        self._stage_and_publish(identity, token, publication, result.state, captures)

    def _stage_and_publish(
        self, identity: LocalIdentity, token: str, publication: MembershipPublication, state: ManagedGroupState,
        captures: list[CapturedEpoch],
    ) -> None:
        operation = StagedMembership(publication, encode_state(state, publication.roster))
        self._store.stage_membership(operation)
        if captures:
            self._staged_epochs[publication.deliveries[0].delivery_id] = captures[0]
            if len(self._staged_epochs) > 64:
                _ = self._staged_epochs.popitem(last=False)
        self._publish(identity, token, operation)

    def _publish(self, identity: LocalIdentity, token: str, operation: StagedMembership) -> None:
        publication = operation.publication
        group, previous, previous_roster = self.load(identity, publication.group_id)
        state, roster = decode_state(operation.snapshot)
        if (
            group.summary.founder_id != identity.profile.id or state.own_leaf_index != 0
            or state.group_id != group.summary.id or state.title != group.summary.name
            or state.epoch != publication.epoch or roster != publication.roster
            or state.require_active_signing_key(0) != self._user(identity).signing_key.public_key().public_bytes_raw()
        ):
            raise ValueError("The staged membership does not match the local group.")
        self._api.publish_membership(token, publication)
        if self.before_advance is not None:
            _ = self.before_advance(identity, token, publication.group_id)
        applied = self._store.apply_membership(
            LocalGroup(group.summary, operation.snapshot, "confirmed"),
            AppliedMembership(publication.epoch, publication.roster), identity.profile.id,
            previous_epoch=publication.epoch - 1, finish_stage=True,
            delivery_id=next((item.delivery_id for item in publication.deliveries
                              if item.recipient_user_id == identity.profile.id), None),
        )
        capture = (self._staged_epochs.pop(publication.deliveries[0].delivery_id, None)
                   if publication.deliveries else None)
        if applied:
            self._observe_epoch(identity, publication.group_id, previous.epoch, publication.epoch,
                                previous, state, previous_roster, roster, captured_epoch=capture)

    def sync(self, identity: LocalIdentity, token: str) -> MembershipSyncResult:
        applied = deferred = 0
        for stage in self._store.list_staged_memberships():
            try:
                self._publish(identity, token, stage)
            except (ApiClientError, ValueError):
                deferred += 1
        deliveries = sorted(self._api.membership_inbox(token), key=lambda item: (item.group.id, item.epoch))
        directory: dict[str, bytes] | None = None
        for item in deliveries:
            delivery_id = item.artifact.delivery_id
            if item.artifact.recipient_user_id != identity.profile.id:
                raise ValueError("A membership delivery belongs to a different user.")
            current = self._store.load_membership(item.group.id)
            if self._store.membership_delivery_applied(delivery_id):
                self._api.acknowledge_membership(token, delivery_id)
                continue
            if item.artifact.kind == "welcome":
                ready = current is None or (not current.active and current.epoch < item.epoch)
            else:
                ready = current is not None and current.active and current.epoch + 1 == item.epoch
            if not ready:
                deferred += 1
                continue
            if item.artifact.kind != "removed" and directory is None:
                directory = self._directory(token)
            try:
                self._apply(identity, token, item, current, directory or {})
            except (ApiClientError, ValueError, KeyError, IndexError, TypeError, InvalidSignature, InvalidTag):
                deferred += 1
                continue
            self._api.acknowledge_membership(token, delivery_id)
            applied += 1
        return MembershipSyncResult(applied, deferred)

    def _apply(
        self, identity: LocalIdentity, token: str, item: MembershipDelivery,
        current: AppliedMembership | None, directory: dict[str, bytes],
    ) -> None:
        kind = item.artifact.kind
        previous: ManagedGroupState | None = None
        previous_roster = current.roster if current is not None else None
        updated: ManagedGroupState | None = None
        captures: list[CapturedEpoch] = []
        capture_epoch = captures.append if self._capture_trace else None
        if kind == "welcome":
            updated = self._open_welcome(identity, token, item, directory, capture_epoch=capture_epoch)
            snapshot = encode_state(updated, item.roster)
        else:
            group, state, roster = self.load(identity, item.group.id)
            if group.summary != item.group or current is None:
                raise ValueError("Membership update does not match the local group.")
            previous, previous_roster = state, roster
            if kind == "removed":
                expected = tuple(None if peer == identity.profile.id else peer for peer in roster)
                if item.artifact.payload or item.invitation_id is not None or expected != item.roster:
                    raise ValueError("Invalid removal notification.")
                snapshot = b""
            else:
                if self.before_advance is not None:
                    state = self.before_advance(identity, token, item.group.id)
                updated = self._apply_commit(item, state, roster, directory, capture_epoch=capture_epoch)
                snapshot = encode_state(updated, item.roster)
        previous_epoch = current.epoch if current is not None else None
        applied = self._store.apply_membership(
            LocalGroup(item.group, snapshot, "confirmed"),
            AppliedMembership(item.epoch, item.roster, active=kind != "removed"),
            identity.profile.id, previous_epoch=previous_epoch,
            delivery_id=item.artifact.delivery_id,
        )
        if applied:
            self._observe_epoch(identity, item.group.id, previous_epoch, item.epoch,
                                previous, updated, previous_roster, item.roster,
                                captured_epoch=captures[0] if captures else None)

    def _observe_epoch(
        self, identity: LocalIdentity, group_id: str, previous_epoch: int | None, epoch: int,
        previous: ManagedGroupState | None, state: ManagedGroupState | None,
        previous_roster: LeafRoster | None, roster: LeafRoster, *, captured_epoch: CapturedEpoch | None,
    ) -> None:
        if self._protocol_feed is not None:
            before = (build_snapshot(previous, previous_roster, identity.profile)
                      if previous is not None and previous_roster is not None else None)
            snapshot = build_snapshot(
                state, roster, identity.profile, capture_trace=self._capture_trace, captured_epoch=captured_epoch,
            ) if state is not None else None
            self._protocol_feed.publish(epoch_event(group_id, previous_epoch, epoch, before, snapshot,
                                                    previous_roster, roster, client_id=identity.profile.id))

    def _open_welcome(
        self, identity: LocalIdentity, token: str, item: MembershipDelivery, directory: dict[str, bytes],
        *, capture_epoch: Callable[[CapturedEpoch], None] | None,
    ) -> ManagedGroupState:
        welcome = decode_welcome(item.artifact.payload)
        if item.invitation_id is None or item.package_id != welcome.package_id:
            raise ValueError("Welcome is missing its approved invitation context.")
        invitation = self._api.get_invitation(token, item.invitation_id)
        if (
            invitation.invitation_id != item.invitation_id or invitation.group_id != item.group.id
            or invitation.group_name != item.group.name or invitation.inviter_user_id != item.group.founder_id
            or invitation.invitee_user_id != identity.profile.id or invitation.status != "completed"
            or invitation.joined_epoch != item.epoch
        ):
            raise ValueError("Welcome does not match the completed invitation.")
        package = self._store.load_invitation_package(identity.profile.id, item.invitation_id)
        if package is None or package.public_package.package_id != welcome.package_id:
            raise ValueError("No matching private package is saved for this Welcome.")
        founder = self._trusted_identity(item.group.founder_id, directory)
        state = WelcomeService().open_welcome(
            self._user(identity), package.private_package, welcome, founder, capture_epoch=capture_epoch,
        )
        if (
            (state.group_id, state.title, state.epoch) != (item.group.id, item.group.name, item.epoch)
            or not item.roster or item.roster[0] != item.group.founder_id or item.roster[-1] != identity.profile.id
            or state.own_leaf_index != len(item.roster) - 1
        ):
            raise ValueError("Welcome does not match the delivered group and epoch.")
        self._check_roster(state, item.roster, directory)
        return state

    def _apply_commit(
        self, item: MembershipDelivery, state: ManagedGroupState, roster: LeafRoster, directory: dict[str, bytes],
        *, capture_epoch: Callable[[CapturedEpoch], None] | None,
    ) -> ManagedGroupState:
        commit = decode_commit(item.artifact.payload)
        if commit.sender_leaf_index != 0:
            raise ValueError("Membership Commit was not signed by the founder.")
        proposal, = commit.proposals
        if (proposal.action == "rotate") != (item.artifact.kind == "rotation"):
            raise ValueError("Membership delivery has the wrong commit action.")
        if proposal.action == "rotate":
            if item.roster != roster or item.invitation_id is not None:
                raise ValueError("Rotation changed the membership roster.")
        elif proposal.action == "add":
            if len(item.roster) != len(roster) + 1 or item.roster[:-1] != roster or item.invitation_id is None:
                raise ValueError("Invalid Add leaf roster.")
            peer, package = item.roster[-1], proposal.invitee
            if peer is None or peer in roster or package is None:
                raise ValueError("Invalid Add invitee.")
            if not self._packages.verify_package(package, self._trusted_identity(peer, directory)):
                raise ValueError("Add package does not match the directory identity.")
        else:
            target = proposal.target_leaf_index
            if target is None or not 0 < target < len(roster) or roster[target] is None:
                raise ValueError("Invalid Remove leaf.")
            if item.invitation_id is not None or item.roster != (*roster[:target], None, *roster[target + 1:]):
                raise ValueError("Invalid Remove leaf roster.")
        updated = self._groups.apply_commit(state, commit, capture_epoch=capture_epoch)
        if updated.epoch != item.epoch:
            raise ValueError("Commit did not produce the requested epoch.")
        self._check_roster(updated, item.roster, directory)
        return updated

    def _directory(self, token: str) -> dict[str, bytes]:
        return {user.profile.id: user.signing_public_key for user in self._api.list_users(token)}

    @staticmethod
    def _trusted_identity(user_id: str, directory: dict[str, bytes]) -> TrustedIdentity:
        key = directory.get(user_id)
        if key is None:
            raise ValueError("The membership user does not have a directory identity.")
        return TrustedIdentity(user_id.encode("utf-8"), key)

    def _check_roster(self, state: ManagedGroupState, roster: LeafRoster, directory: dict[str, bytes]) -> None:
        for user_id, key in zip(roster, state.member_signing_keys, strict=True):
            expected = self._trusted_identity(user_id, directory).signing_public_key if user_id is not None else None
            if key != expected:
                raise ValueError("The delivered roster does not match the group signing keys.")
