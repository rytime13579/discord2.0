from dataclasses import replace

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from Security.client import ClientSecurity, TrustedIdentity
from Security.models.group_models.managed_group_state import ManagedGroupState


def device(user_id: str) -> ClientSecurity:
    key = Ed25519PrivateKey.generate()
    return ClientSecurity(user_id, user_id.title(), key.private_bytes_raw())


@pytest.fixture
def joined_group() -> tuple[ClientSecurity, ManagedGroupState, ClientSecurity, ManagedGroupState]:
    alice, bob = device("alice"), device("bob")
    genesis = alice.create_group("client-api-group", "Client API")
    assert (genesis.group_id, genesis.title, genesis.epoch) == ("client-api-group", "Client API", 0)
    package, = bob.generate_key_packages()
    added = alice.add_member(genesis, package.public_package, TrustedIdentity(b"bob", bob.signing_public_key))
    joined = bob.join_group(added.welcome, package.private_package, TrustedIdentity(b"alice", alice.signing_public_key))
    assert genesis.epoch == 0
    assert joined.group_id == genesis.group_id
    assert joined.transcript_hash == added.state.transcript_hash
    return alice, added.state, bob, joined


def test_messages_stage_ratchets_without_advancing_supplied_state(
    joined_group: tuple[ClientSecurity, ManagedGroupState, ClientSecurity, ManagedGroupState],
) -> None:
    alice, alice_group, bob, bob_group = joined_group
    sent = alice.encrypt_message(alice_group, "hello")
    assert sent.envelope.group_id == alice_group.group_id
    assert sent.envelope.epoch == alice_group.epoch
    assert alice_group.epoch_message_count == 0
    assert sent.state.epoch_message_count == 1

    with pytest.raises(InvalidTag):
        _ = bob.decrypt_message(bob_group, replace(sent.envelope, ciphertext=sent.envelope.ciphertext + b"\x00"))
    assert bob_group.epoch_message_count == 0
    received = bob.decrypt_message(bob_group, sent.envelope)
    assert (received.sender_leaf_index, received.plaintext) == (0, "hello")
    assert bob_group.epoch_message_count == 0
    assert received.state.epoch_message_count == 1

    reply = bob.encrypt_message(received.state, "reply")
    assert received.state.epoch_message_count == 1
    acknowledged = alice.decrypt_message(sent.state, reply.envelope)
    assert (acknowledged.sender_leaf_index, acknowledged.plaintext) == (1, "reply")
    assert acknowledged.state.epoch_message_count == 2


def test_merge_commit_requires_current_state_and_consumes_transition_once(
    joined_group: tuple[ClientSecurity, ManagedGroupState, ClientSecurity, ManagedGroupState],
) -> None:
    alice, alice_group, bob, bob_group = joined_group
    charlie = device("charlie")
    package, = charlie.generate_key_packages()
    added = alice.add_member(
        alice_group, package.public_package, TrustedIdentity(b"charlie", charlie.signing_public_key),
    )
    staged = bob.process_commit(bob_group, added.commit)
    same_commit = bob.process_commit(bob_group, added.commit)
    assert bob_group.epoch == 1

    sent = alice.encrypt_message(alice_group, "old epoch")
    advanced = bob.decrypt_message(bob_group, sent.envelope).state
    for stale in (
        replace(bob_group, group_id="different-group"),
        replace(bob_group, epoch=bob_group.epoch + 1),
        replace(bob_group, transcript_hash=bytes(32)),
        advanced,
    ):
        with pytest.raises(ValueError, match="does not match the current group state"):
            _ = bob.merge_commit(stale, staged)

    merged = bob.merge_commit(bob_group, staged)
    assert merged.epoch == added.state.epoch == 2
    assert merged.transcript_hash == added.state.transcript_hash
    assert bob_group.epoch == 1
    with pytest.raises(ValueError, match="already been merged"):
        _ = bob.merge_commit(bob_group, staged)
    with pytest.raises(ValueError, match="does not match the current group state"):
        _ = bob.merge_commit(merged, same_commit)
    with pytest.raises(ValueError, match="group or epoch mismatch"):
        _ = bob.process_commit(merged, added.commit)
