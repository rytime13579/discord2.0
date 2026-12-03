"""Use the ciphertext archive with the currently applied local epoch."""

from dataclasses import replace
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from Security.models.group_models.managed_group_state import ManagedGroupState
from Security.models.user import User
from Security.services.message_services.message_service import MessageService, MissingSenderGeneration

from ..networking.api_client import ApiClient, ApiHttpError, ApiMalformedResponseError
from ..models.messaging.chat import ArchiveEntry, ChatEntry, ChatSync
from ..membership.membership_codec import decode_state, encode_state
from ..membership.membership_service import MembershipService
from ..models.accounts.local_identity import LocalIdentity
from ..models.groups.membership import LeafRoster
from ..storage.state_store import ClientStateStore


class ChatService:
    def __init__(self, store: ClientStateStore, api: ApiClient, membership: MembershipService) -> None:
        self._store: ClientStateStore = store
        self._api: ApiClient = api
        self._membership: MembershipService = membership
        self._messages: MessageService = MessageService()

    def _load(
        self, identity: LocalIdentity, group_id: str
    ) -> tuple[ManagedGroupState, LeafRoster, bytes | None]:
        _, state, roster = self._membership.load(identity, group_id)
        saved = self._store.chat_snapshot(group_id, state.epoch)
        if saved is None:
            return state, roster, None
        restored, saved_roster = decode_state(saved)
        if (restored.group_id, restored.epoch, restored.own_leaf_index, restored.transcript_hash, saved_roster) != (
            state.group_id, state.epoch, state.own_leaf_index, state.transcript_hash, roster,
        ):
            raise ValueError("Stored ratchets do not match the applied group state.")
        return restored, roster, saved

    def send(self, identity: LocalIdentity, token: str, group_id: str, body: str) -> ChatEntry:
        if not body.strip():
            raise ValueError("Enter a message.")
        if any(entry.index is None for entry in self._store.chat_entries(group_id)):
            raise ValueError("Retry the pending message before sending another.")
        return self._send(identity, token, group_id, body)

    def _send(self, identity: LocalIdentity, token: str, group_id: str, body: str, replaces: UUID | None = None) -> ChatEntry:
        state, roster, before = self._load(identity, group_id)
        status = self._api.archive_status(token, group_id, state.epoch)
        if status.active_epoch != state.epoch:
            raise ValueError("A newer epoch is published. Sync before sending.")
        if status.full or state.rotation_due:
            raise ValueError("Epoch rotation is required. Sync to publish or wait for the founder.")
        signer = User(identity.profile.id, identity.profile.display_name,
                      Ed25519PrivateKey.from_private_bytes(identity.signing_private_key))
        packet = self._messages.encrypt(signer, state, body)
        entry = ChatEntry(uuid4(), packet, identity.profile.id, body, None, replaces)
        self._store.save_chat(entry, before, encode_state(state, roster))
        return self._upload(token, entry)

    def retry(self, identity: LocalIdentity, token: str, group_id: str, message_id: UUID) -> ChatEntry:
        _ = self._membership.load(identity, group_id)
        for entry in self._store.chat_entries(group_id, include_replaced=True):
            if entry.id == message_id and entry.sender == identity.profile.id:
                if entry.index is not None:
                    return entry
                return self._upload(token, entry)
        raise ValueError("Unknown outgoing message.")

    def recover(self, identity: LocalIdentity, token: str, group_id: str, message_id: UUID) -> ChatEntry:
        # Resolve ambiguous receipts using the immutable old envelope first.
        entries = self._store.chat_entries(group_id, include_replaced=True)
        successors = {entry.replaces: entry.id for entry in entries if entry.replaces is not None}
        while message_id in successors:
            message_id = successors[message_id]
        try:
            return self.retry(identity, token, group_id, message_id)
        except ApiHttpError as error:
            if error.archive_rejection != "epoch-closed":
                raise
        for entry in entries:
            if entry.id == message_id and entry.sender == identity.profile.id and entry.index is None:
                state, _, _ = self._load(identity, group_id)
                if state.epoch <= entry.packet.epoch:
                    raise ValueError("Apply the newer epoch before recovering this send.")
                return self._send(identity, token, group_id, entry.body, entry.id)
        raise ValueError("The pending send was already replaced.")

    def _upload(self, token: str, entry: ChatEntry) -> ChatEntry:
        receipt = self._api.upload_message(token, entry.id, entry.packet)
        _ = self._store.confirm_chat(entry, receipt.index)
        return replace(entry, index=receipt.index)

    def history(self, identity: LocalIdentity, group_id: str) -> tuple[ChatEntry, ...]:
        _ = self._membership.load(identity, group_id)
        return tuple(self._store.chat_entries(group_id))

    def drain_closed_epoch(self, identity: LocalIdentity, token: str, group_id: str) -> ManagedGroupState:
        state, _, _ = self._load(identity, group_id)
        boundary = self._api.archive_status(token, group_id, state.epoch)
        if boundary.active_epoch <= state.epoch:
            raise ValueError("Cannot advance until the prior archive epoch closes.")
        result = self._sync_epoch(identity, token, group_id)
        state, _, _ = self._load(identity, group_id)
        if self._accepted_local(group_id, state.epoch) != boundary.accepted or (
            result.missing_generation or result.invalid or result.missing_packet
        ):
            raise ValueError("Waiting for missing messages in the closing epoch.")
        return state

    def _accepted_local(self, group_id: str, epoch: int) -> int:
        return sum(entry.index is not None and entry.packet.epoch == epoch
                   for entry in self._store.chat_entries(group_id))

    def sync(self, identity: LocalIdentity, token: str, group_id: str) -> ChatSync:
        before = self._accepted_messages(group_id, identity.profile.id)
        membership = self._membership.sync(identity, token)
        result = self._sync_epoch(identity, token, group_id)
        state, roster, _ = self._load(identity, group_id)
        status = self._api.archive_status(token, group_id, state.epoch)
        waiting = status.active_epoch == state.epoch and status.full and state.own_leaf_index != 0
        if (status.active_epoch == state.epoch and status.full and state.own_leaf_index == 0
                and self._accepted_local(group_id, state.epoch) == status.accepted
                and not result.invalid and not result.missing_generation and not result.missing_packet
                and self._store.load_staged_membership(group_id) is None):
            self._membership.rotate(identity, token, state, roster)
            result = self._sync_epoch(identity, token, group_id)
        return replace(result, received=len(self._accepted_messages(group_id, identity.profile.id) - before),
                       deferred_membership=membership.deferred, waiting_for_founder=waiting)

    def _accepted_messages(self, group_id: str, local_user: str) -> set[UUID]:
        return {entry.id for entry in self._store.chat_entries(group_id) if entry.index is not None and entry.sender != local_user}

    def _sync_epoch(self, identity: LocalIdentity, token: str, group_id: str) -> ChatSync:
        state, _, _ = self._load(identity, group_id)
        known = {entry.id: entry for entry in self._store.chat_entries(group_id, include_replaced=True)}
        pending: list[ArchiveEntry] = []
        other_epoch: list[UUID] = []
        invalid: list[UUID] = []
        missing_packet: list[UUID] = []
        for ref in self._api.transcript(token, group_id):
            saved = known.get(ref.id)
            if saved is not None and saved.index is not None:
                if saved.index != ref.index or saved.packet.epoch != ref.epoch:
                    invalid.append(ref.id)
            elif ref.epoch == state.epoch:
                pending.append(ref)
            else:
                other_epoch.append(ref.id)

        received = 0
        while pending:
            deferred: list[ArchiveEntry] = []
            for ref in pending:
                try:
                    packet = self._api.retrieve_message(token, group_id, ref)
                except ApiMalformedResponseError:
                    invalid.append(ref.id)
                    continue
                except ApiHttpError as error:
                    if error.status_code != 404:
                        raise
                    missing_packet.append(ref.id)
                    continue
                saved = known.get(ref.id)
                if saved is not None:
                    if saved.packet == packet:
                        _ = self._store.confirm_chat(saved, ref.index)
                    else:
                        invalid.append(ref.id)
                    continue
                state, roster, before = self._load(identity, group_id)
                if ref.epoch != state.epoch:
                    other_epoch.append(ref.id)
                    continue
                try:
                    leaf, body = self._messages.decrypt_with_sender(state, packet)
                except MissingSenderGeneration:
                    deferred.append(ref)
                    continue
                except (ValueError, InvalidSignature, InvalidTag):
                    invalid.append(ref.id)
                    continue
                sender = roster[leaf]
                if sender is None:
                    invalid.append(ref.id)
                    continue
                entry = ChatEntry(ref.id, packet, sender, body, ref.index)
                self._store.save_chat(entry, before, encode_state(state, roster))
                received += 1
            stalled = len(deferred) == len(pending)
            pending = deferred
            if stalled:
                break
        return ChatSync(received, tuple(ref.id for ref in pending),
                        tuple(other_epoch), tuple(invalid), tuple(missing_packet))
