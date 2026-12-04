from dataclasses import replace

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from SecurityPY import ClientSecurity, TrustedIdentity, ManagedGroupState, WelcomeContext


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
    assert joined.policy == added.state.policy == genesis.policy == "equal-member"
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


def test_equal_member_adds_removes_creator_and_rotates(
    joined_group: tuple[ClientSecurity, ManagedGroupState, ClientSecurity, ManagedGroupState],
) -> None:
    alice, alice_group, bob, bob_group = joined_group
    charlie = device("charlie")
    package, = charlie.generate_key_packages()
    added = bob.add_member(bob_group, package.public_package, TrustedIdentity(b"charlie", charlie.signing_public_key))
    assert added.commit.sender_leaf_index == 1
    with pytest.raises(InvalidSignature):
        _ = charlie.join_group(added.welcome, package.private_package, TrustedIdentity(b"alice", alice.signing_public_key))
    bob_identity = TrustedIdentity(b"bob", bob.signing_public_key)
    expected = WelcomeContext(bob_group.group_id, 2, 2, 1)
    with pytest.raises(ValueError, match="group state does not match"):
        _ = charlie.join_group(added.welcome, package.private_package, bob_identity, expected=replace(expected, sender_leaf_index=0))
    charlie_group = charlie.join_group(added.welcome, package.private_package, bob_identity, expected=expected)
    with pytest.raises(InvalidSignature):
        _ = alice.process_commit(replace(alice_group, policy="legacy"), added.commit)
    alice_group = alice.merge_commit(alice_group, alice.process_commit(alice_group, added.commit))
    assert charlie_group.transcript_hash == alice_group.transcript_hash == added.state.transcript_hash

    removed = bob.remove_member(added.state, 0)
    alice.verify_removal(alice_group, removed.commit)
    with pytest.raises(InvalidSignature):
        alice.verify_removal(alice_group, replace(removed.commit, signature=bytes(64)))
    with pytest.raises(ValueError, match="removed member"):
        _ = alice.process_commit(alice_group, removed.commit)
    with pytest.raises(ValueError, match="does not remove this device"):
        charlie.verify_removal(charlie_group, removed.commit)
    bob_group = removed.state
    charlie_group = charlie.merge_commit(charlie_group, charlie.process_commit(charlie_group, removed.commit))
    assert bob_group.own_leaf_index == 1 and charlie_group.own_leaf_index == 2
    assert bob_group.member_signing_keys == (None, bob.signing_public_key, charlie.signing_public_key)
    assert all(0 not in node.encrypted_path_secrets for node in removed.commit.update_path.nodes)
    with pytest.raises(ValueError, match="own removal"):
        _ = bob.remove_member(bob_group, 1)
    with pytest.raises(ValueError, match="vacant"):
        _ = bob.remove_member(bob_group, 0)

    for count in range(7):
        sent = bob.encrypt_message(bob_group, str(count))
        bob_group = sent.state
        charlie_group = charlie.decrypt_message(charlie_group, sent.envelope).state
        old_secrets = replace(alice_group, epoch=bob_group.epoch, transcript_hash=bob_group.transcript_hash)
        with pytest.raises(InvalidTag):
            _ = alice.decrypt_message(old_secrets, sent.envelope)
    rotated = charlie.rotate_epoch(charlie_group)
    assert rotated.commit.sender_leaf_index == 2
    with pytest.raises(ValueError, match="vacant"):
        _ = bob.process_commit(bob_group, replace(rotated.commit, sender_leaf_index=0))
    verified = bob.merge_commit(bob_group, bob.process_commit(bob_group, rotated.commit))
    assert verified.member_signing_keys == bob_group.member_signing_keys
    assert verified.transcript_hash == rotated.state.transcript_hash

    dana = device("dana")
    dana_package, = dana.generate_key_packages()
    after_removal = bob.add_member(verified, dana_package.public_package, TrustedIdentity(b"dana", dana.signing_public_key))
    dana_group = dana.join_group(after_removal.welcome, dana_package.private_package, TrustedIdentity(b"bob", bob.signing_public_key))
    assert dana_group.own_leaf_index == 3 and dana_group.member_signing_keys[0] is None
