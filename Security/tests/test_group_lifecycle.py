from dataclasses import replace

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from Security.models.user import User
from Security.services.group_services.group_service import GroupService
from Security.services.group_services.key_services.key_package_service import KeyPackageService
from Security.services.group_services.key_services.tree_key_service import TreeKeyService
from Security.services.message_services.message_service import MessageService, MissingSenderGeneration

from .test_epoch_rotation import Chat, chat as chat, identity, managed, send


def test_add_welcome_and_existing_member_commit() -> None:
    packages = KeyPackageService()
    groups = GroupService(packages, TreeKeyService())
    messages = MessageService()
    alice, bob, charlie = [User(name, name.title()) for name in ("alice", "bob", "charlie")]
    founder = groups.create_group(alice, "Lifecycle")
    bob_package, = packages.generate_packages(bob, identity(bob).credential, 1)
    first = groups.add_member(alice, founder, bob_package, identity(bob))
    joined = groups.accept_welcome(bob, first.welcome, expected_inviter=identity(alice))
    assert joined.epoch == first.state.epoch == 1
    assert joined.transcript_hash == first.state.transcript_hash
    assert joined.member_signing_keys == first.state.member_signing_keys == (
        identity(alice).signing_public_key, identity(bob).signing_public_key,
    )
    assert messages.decrypt(joined, messages.encrypt(alice, first.state, "first epoch")) == "first epoch"

    charlie_package, = packages.generate_packages(charlie, identity(charlie).credential, 1)
    second = groups.add_member(alice, first.state, charlie_package, identity(charlie))
    bob_state = groups.apply_commit(joined, second.commit)
    charlie_state = groups.accept_welcome(charlie, second.welcome, expected_inviter=identity(alice))
    pairs = [(alice, second.state), (bob, bob_state), (charlie, charlie_state)]
    roster = tuple(identity(peer).signing_public_key for peer, _ in pairs)
    for index, (_, state) in enumerate(pairs):
        assert state.epoch == 2
        assert state.own_leaf_index == index
        assert state.transcript_hash == second.state.transcript_hash
        assert state.member_signing_keys == roster
    for sender, sender_state in pairs:
        packet = messages.encrypt(sender, sender_state, sender.user_id)
        for recipient, recipient_state in pairs:
            if recipient is not sender:
                assert messages.decrypt(recipient_state, packet) == sender.user_id


def test_ratchet_gaps_and_authentication_failures_preserve_progress(chat: Chat) -> None:
    _, messages, members, gid = chat
    alice, bob, charlie = members
    receiver = managed(bob, gid)
    first = messages.encrypt(alice, managed(alice, gid), "first")
    second = messages.encrypt(alice, managed(alice, gid), "second")
    third = messages.encrypt(charlie, managed(charlie, gid), "independent")

    with pytest.raises(MissingSenderGeneration):
        _ = messages.decrypt(receiver, second)
    assert receiver.get_sender_ratchet(0) is None
    assert messages.decrypt(receiver, third) == "independent"
    other_chain = receiver.get_sender_ratchet(2)
    assert other_chain is not None and other_chain.next_generation == 1

    tampered = replace(first, ciphertext=bytes([first.ciphertext[0] ^ 1]) + first.ciphertext[1:])
    with pytest.raises(InvalidTag):
        _ = messages.decrypt(receiver, tampered)
    assert receiver.get_sender_ratchet(0) is None

    # A valid AEAD envelope under a different pinned signing key fails signature verification.
    wrong_identity = replace(receiver, member_signing_keys=(
        identity(charlie).signing_public_key, *receiver.member_signing_keys[1:],
    ))
    with pytest.raises(InvalidSignature):
        _ = messages.decrypt(wrong_identity, first)
    assert receiver.get_sender_ratchet(0) is None
    assert messages.decrypt(receiver, first) == "first"
    assert messages.decrypt(receiver, second) == "second"
    chain = receiver.get_sender_ratchet(0)
    assert chain is not None and chain.next_generation == 2
    with pytest.raises(ValueError, match="replayed or out of order"):
        _ = messages.decrypt(receiver, first)
    assert receiver.get_sender_ratchet(0) is chain
    assert receiver.get_sender_ratchet(2) is other_chain


def test_remove_vacates_leaf_and_old_epoch_secrets_fail_authentication(chat: Chat) -> None:
    groups, messages, members, gid = chat
    alice, bob, charlie = members
    former = managed(charlie, gid)
    result = groups.remove_member(alice, managed(alice, gid), former.own_leaf_index)
    alice.groups[gid] = result.state
    bob.groups[gid] = groups.apply_commit(managed(bob, gid), result.commit)
    for remaining in (alice, bob):
        state = managed(remaining, gid)
        assert state.member_signing_keys[former.own_leaf_index] is None
        assert not state.ratchet_tree.get_leaf(former.own_leaf_index).public_key
        assert state.transcript_hash == result.state.transcript_hash
    with pytest.raises(ValueError, match="removed member"):
        _ = groups.apply_commit(former, result.commit)

    packet = send(messages, [alice, bob], gid, alice, "after removal")
    _ = send(messages, [alice, bob], gid, bob, "still a member")
    with pytest.raises(ValueError, match="epoch mismatch"):
        _ = messages.decrypt(former, packet)
    public_context_with_old_secrets = replace(
        former, epoch=result.state.epoch, transcript_hash=result.state.transcript_hash,
    )
    with pytest.raises(InvalidTag):
        _ = messages.decrypt(public_context_with_old_secrets, packet)


def test_exposed_identity_key_does_not_supply_group_secrets(chat: Chat) -> None:
    _, messages, members, gid = chat
    alice, bob, _ = members
    receiver = managed(bob, gid)
    packet = messages.encrypt(alice, managed(alice, gid), "private")
    identity_only = User(bob.user_id, bob.display_name, bob.signing_key)
    assert not identity_only.groups and not identity_only.private_packages
    no_group_secrets = replace(receiver, _epoch_secrets=None, _private_tree_keys={}, _sender_ratchets={})
    with pytest.raises(ValueError, match="initialized managed group"):
        _ = messages.decrypt(no_group_secrets, packet)
    assert messages.decrypt(receiver, packet) == "private"


def test_retained_epoch_secrets_allow_same_epoch_history_decryption(chat: Chat) -> None:
    _, messages, members, gid = chat
    alice, bob, _ = members
    receiver = managed(bob, gid)
    packet = messages.encrypt(alice, managed(alice, gid), "already received")
    assert messages.decrypt(receiver, packet) == "already received"

    # Model exposure of full EpochSecrets and public context, with no saved chain or tree keys.
    # Full state compromise therefore lacks within-epoch forward secrecy for received messages.
    assert receiver.epoch_secrets is not None
    exposed = replace(receiver, _sender_ratchets={}, _private_tree_keys={})
    assert messages.decrypt(exposed, packet) == "already received"
