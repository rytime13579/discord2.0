from dataclasses import replace

import pytest
from cryptography.exceptions import InvalidSignature

from Security.models.group_models.group_state import SenderRatchet
from Security.models.group_models.managed_group_state import ManagedGroupState
from Security.models.key_models.protocols.application_message import ApplicationMessage
from Security.models.key_models.protocols.commit import SignedCommit
from Security.models.key_models.protocols.proposal import Proposal
from Security.models.user import User
from Security.services.group_services.group_service import GroupService
from Security.services.group_services.key_services.key_package_service import (
    KeyPackageService, TrustedIdentity,
)
from Security.services.group_services.key_services.tree_key_service import TreeKeyService
from Security.services.message_services.message_service import CapturedRatchetStep, MessageService, RatchetStep


Chat = tuple[GroupService, MessageService, list[User], str]


def managed(user: User, group_id: str) -> ManagedGroupState:
    state = user.groups[group_id]
    assert isinstance(state, ManagedGroupState)
    return state


def identity(user: User) -> TrustedIdentity:
    return TrustedIdentity(user.user_id.encode(), user.signing_key.public_key().public_bytes_raw())


@pytest.fixture
def chat() -> Chat:
    packages = KeyPackageService()
    groups = GroupService(packages, TreeKeyService())
    messages = MessageService()
    alice, bob, charlie = [User(name, name) for name in ("alice", "bob", "charlie")]
    state = groups.create_group(alice, "Rotation test")
    gid = state.group_id
    members = [alice]
    for peer in (bob, charlie):
        expected = identity(peer)
        package, = packages.generate_packages(peer, expected.credential, 1)
        result = groups.add_member(alice, managed(alice, gid), package, expected)
        for existing in members[1:]:
            existing.groups[gid] = groups.apply_commit(managed(existing, gid), result.commit)
        _ = groups.accept_welcome(peer, result.welcome, expected_inviter=identity(alice))
        alice.groups[gid] = result.state
        members.append(peer)
    return groups, messages, members, gid


def send(messages: MessageService, members: list[User], gid: str, sender: User, text: str) -> ApplicationMessage:
    packet = messages.encrypt(sender, sender.groups[gid], text)
    for peer in members:
        if peer is not sender:
            assert messages.decrypt(peer.groups[gid], packet) == text
    return packet


def rotate(groups: GroupService, members: list[User], gid: str) -> SignedCommit:
    alice = members[0]
    result = groups.rotate_epoch(alice, managed(alice, gid))
    for peer in members[1:]:
        peer.groups[gid] = groups.apply_commit(managed(peer, gid), result.commit)
    alice.groups[gid] = result.state
    return result.commit


def test_capture_records_the_verified_ratchet_step_once(chat: Chat, monkeypatch: pytest.MonkeyPatch) -> None:
    _, messages, (alice, bob, charlie), gid = chat
    sender, receiver, unobserved = (managed(peer, gid) for peer in (alice, bob, charlie))
    leaf = sender.own_leaf_index
    initial = messages.current_receive_chains(sender)[leaf]
    assert initial is not None
    steps: list[CapturedRatchetStep] = []
    derived: list[RatchetStep] = []
    advance = messages.advance_ratchet

    def count_derivation(ratchet: SenderRatchet) -> RatchetStep:
        step = advance(ratchet)
        derived.append(step)
        return step

    monkeypatch.setattr(messages, "advance_ratchet", count_derivation)
    packet = messages.encrypt(alice, sender, "Verified message", capture_step=steps.append)
    assert len(derived) == len(steps) == 1
    sent = steps[0]

    # Sender metadata and AES authentication still pass with the wrong public signing key.
    keys = list(receiver.member_signing_keys)
    keys[leaf] = charlie.signing_key.public_key().public_bytes_raw()
    with monkeypatch.context() as wrong_signer:
        wrong_signer.setattr(receiver, "member_signing_keys", tuple(keys))
        with pytest.raises(InvalidSignature):
            _ = messages.decrypt_with_sender(receiver, packet, capture_step=steps.append)
    assert receiver.epoch_message_count == 0
    assert len(derived) == 2 and len(steps) == 1

    assert messages.decrypt_with_sender(receiver, packet, capture_step=steps.append) == (leaf, "Verified message")
    assert messages.decrypt(unobserved, packet) == "Verified message"
    assert len(derived) == 4 and len(steps) == 2
    captures_match = sent == steps[1]
    assert captures_match
    input_matches = sent.input_chain_secret == initial.chain_secret and sent.generation == initial.next_generation
    assert input_matches
    assert sent.generation == 0 and sent.next_generation == 1
    key_matches = sent.message_key.key == derived[0].message_key
    assert key_matches
    secrets = sender.epoch_secrets
    assert secrets is not None
    assert messages.open_with_message_key(
        packet, sender.transcript_hash, secrets.sender_data_secret, sender.require_active_signing_key, sent.message_key,
    ) == "Verified message"
    assert sender.get_sender_ratchet(leaf) is derived[0].next_ratchet
    for state in (sender, receiver, unobserved):
        chain = state.get_sender_ratchet(leaf)
        assert chain is not None
        output_matches = (chain.chain_secret, chain.next_generation) == (sent.next_chain_secret, sent.next_generation)
        assert output_matches
        assert state.epoch_message_count == 1


def test_seven_messages_rotate_and_repeat(chat: Chat) -> None:
    groups, messages, members, gid = chat
    alice = members[0]
    original_epoch = alice.groups[gid].epoch
    roster = managed(alice, gid).member_signing_keys
    positions = {peer.user_id: managed(peer, gid).own_leaf_index for peer in members}
    for cycle in range(2):
        old_secrets = managed(alice, gid).epoch_secrets
        assert old_secrets is not None
        packet = send(messages, members, gid, members[0], "0")
        for i in range(7):
            if i:
                packet = send(messages, members, gid, members[i % 3], str(i))
            assert packet.epoch == original_epoch + cycle
            assert all(p.groups[gid].epoch_message_count == i + 1 for p in members)
            assert all(p.groups[gid].rotation_due == (i == 6) for p in members)
        with pytest.raises(ValueError, match="rotation required"):
            _ = messages.encrypt(alice, alice.groups[gid], "too early")
        commit = rotate(groups, members, gid)
        assert commit.proposals[0].action == "rotate"
        assert all(p.groups[gid].epoch == original_epoch + cycle + 1 for p in members)
        assert all(p.groups[gid].epoch_message_count == 0 for p in members)
        assert all(managed(p, gid).member_signing_keys == roster for p in members)
        new_state = managed(alice, gid)
        new_secrets = new_state.epoch_secrets
        assert new_secrets is not None
        assert new_secrets.encryption_secret != old_secrets.encryption_secret
        for peer in members:
            state = managed(peer, gid)
            assert state.own_leaf_index == positions[peer.user_id]
            assert state.transcript_hash == new_state.transcript_hash
            assert state.epoch_secrets is not None
            assert state.epoch_secrets.encryption_secret == new_secrets.encryption_secret
        with pytest.raises(ValueError, match="epoch mismatch"):
            _ = messages.decrypt(members[1].groups[gid], packet)
        with pytest.raises(ValueError, match="epoch mismatch"):
            _ = groups.apply_commit(managed(members[1], gid), commit)
    assert send(messages, members, gid, members[1], "new epoch works").epoch == original_epoch + 2


def test_early_rotation_and_replay_do_not_advance(chat: Chat) -> None:
    groups, messages, members, gid = chat
    alice, bob, charlie = members
    with pytest.raises(ValueError, match="limit has not been reached"):
        _ = groups.rotate_epoch(alice, managed(alice, gid))
    packet = send(messages, members, gid, alice, "first")
    with pytest.raises(ValueError, match="replayed or out of order"):
        _ = messages.decrypt(bob.groups[gid], packet)
    assert bob.groups[gid].epoch_message_count == 1
    for i in range(5):
        _ = send(messages, members, gid, members[i % 3], str(i))
    seventh = messages.encrypt(alice, alice.groups[gid], "seventh")
    assert messages.decrypt(charlie.groups[gid], seventh) == "seventh"
    result = groups.rotate_epoch(alice, managed(alice, gid))
    with pytest.raises(ValueError, match="remaining epoch messages"):
        _ = groups.apply_commit(managed(bob, gid), result.commit)
    assert bob.groups[gid].epoch_message_count == 6
    assert messages.decrypt(bob.groups[gid], seventh) == "seventh"
    with pytest.raises(ValueError, match="Only the founder"):
        _ = groups.rotate_epoch(bob, managed(bob, gid))
    bad = replace(result.commit, signature=b"\x00" * 64)
    with pytest.raises(InvalidSignature):
        _ = groups.apply_commit(managed(bob, gid), bad)
    assert groups.apply_commit(managed(bob, gid), result.commit).epoch_message_count == 0
    with pytest.raises(ValueError, match="membership payload"):
        _ = Proposal(gid, bob.groups[gid].epoch, 0, "rotate", target_leaf_index=1)


def test_membership_change_resets_count(chat: Chat) -> None:
    groups, messages, members, gid = chat
    alice, bob, charlie = members
    _ = send(messages, members, gid, alice, "before removal")
    old_state = charlie.groups[gid]
    result = groups.remove_member(alice, managed(alice, gid), old_state.own_leaf_index)
    bob.groups[gid] = groups.apply_commit(managed(bob, gid), result.commit)
    alice.groups[gid] = result.state
    remaining = [alice, bob]
    assert all(p.groups[gid].epoch_message_count == 0 for p in remaining)
    for i in range(7):
        _ = send(messages, remaining, gid, remaining[i % 2], str(i))
    _ = rotate(groups, remaining, gid)
    for index, peer in enumerate(remaining):
        state = managed(peer, gid)
        assert state.epoch == result.state.epoch + 1
        assert state.own_leaf_index == index
        assert state.member_signing_keys == result.state.member_signing_keys
        assert state.member_signing_keys[old_state.own_leaf_index] is None
        assert not state.ratchet_tree.get_leaf(old_state.own_leaf_index).public_key
    packet = send(messages, remaining, gid, alice, "after rotation")
    with pytest.raises(ValueError, match="epoch mismatch"):
        _ = messages.decrypt(old_state, packet)
