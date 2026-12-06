from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from httpx2 import Response
from pydantic import TypeAdapter
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from SecurityPY import ClientSecurity, GeneratedKeyPackage, SignedCommit, TrustedIdentity, Welcome
from SecurityPY.membership_wire import decode_welcome, encode_commit, encode_welcome
from Server.models import BrowserAccount, BrowserDevice, ChatGroup, Friendship, GroupEpoch, GroupInvitation, MembershipDelivery
from Server.schemas.invitation_claim_response import InvitationClaimResponse
from Server.schemas.invitation_response import InvitationResponse
from Server.schemas.membership_delivery import MembershipInboxItem
from Server.schemas.public_key_package import PublicKeyPackagePayload, encode_binary

from .client_account import ClientAccount
from .test_browser_delivery_retention import browser_account, delivery
from .test_group_invitations import accept, claim, created, invite
from .test_group_registration_and_epoch_roster import race, register_equal, snapshots
from .test_message_archive import packet
from .test_user_directory_and_key_packages import (
    alice as alice, auth, bob as bob, client as client, engine as engine, register_test_account,
)

GROUP = "/api/groups/demo"
INBOX = "/api/membership-inbox"


def prepare_invitation(
    client: TestClient, inviter: str, invitee: str, candidate: ClientSecurity,
) -> tuple[UUID, GeneratedKeyPackage]:
    invitation_id = created(invite(client, invitee=invitee, caller=inviter))
    package, = candidate.generate_key_packages()
    key_package = PublicKeyPackagePayload.model_validate(package.public_package, from_attributes=True)
    assert accept(client, invitation_id, key_package.model_dump(mode="json"), invitee).status_code == 200
    assert claim(client, invitation_id, inviter).status_code == 200
    return invitation_id, package


def publication(
    commit: SignedCommit, before: Sequence[str | None], after: Sequence[str | None], *,
    message_count: int = 0, invitation: UUID | None = None, welcome: Welcome | None = None,
) -> dict[str, object]:
    encoded = encode_binary(encode_commit(commit))
    proposal, = commit.proposals
    drafts = [
        delivery(peer, "rotation" if proposal.action == "rotate" else "commit" if peer in after else "removed", encoded)
        for peer in before if peer is not None
    ]
    if welcome is not None:
        recipient = next(peer for peer in after if peer is not None and peer not in before)
        drafts.append(delivery(recipient, "welcome", encode_binary(encode_welcome(welcome))))
    return {
        "member_user_ids": [peer for peer in after if peer is not None],
        "previous_message_count": message_count,
        "invitation_id": str(invitation) if invitation else None,
        "membership": {"leaf_user_ids": after, "deliveries": drafts},
    }


def publish(client: TestClient, epoch: int, caller: str, body: dict[str, object]) -> Response:
    return client.put(f"{GROUP}/epochs/{epoch}", headers=auth(caller), json=body)


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_equal_members_publish_authenticated_transitions(
    client: TestClient, engine: Engine, alice: ClientAccount, bob: ClientAccount,
) -> None:
    charlie = ClientAccount("charlie", "Charlie")
    with Session(engine) as db:
        register_test_account(db, charlie)
    for device_id in (alice.user_id, bob.user_id, charlie.user_id):
        _ = browser_account(engine, device_id)
    founder, peer, guest = alice.security(), bob.security(), charlie.security()
    genesis = founder.create_group("demo", "Chat")
    assert register_equal(client, genesis.ratchet_tree.get_leaf(0).public_key).status_code == 200
    invitation, key = prepare_invitation(client, "alice", "bob", peer)
    first = founder.add_member(genesis, key.public_package, TrustedIdentity(b"bob", peer.signing_public_key))
    body = publication(first.commit, ["alice"], ["alice", "bob"], invitation=invitation, welcome=first.welcome)
    assert publish(client, 1, "bob", body).status_code == 403
    assert publish(client, 1, "alice", body).status_code == 200
    assert publish(client, 1, "alice", body).status_code == 200
    for recipient in ("alice", "bob"):
        pending = client.get(INBOX, headers=auth(recipient))
        delivery_item, = TypeAdapter(list[MembershipInboxItem]).validate_json(pending.content)
        assert client.put(f"{INBOX}/{delivery_item.delivery_id}/ack", headers=auth(recipient)).status_code == 204
        if recipient == "alice":
            with Session(engine) as db:
                compacted = db.get_one(MembershipDelivery, delivery_item.delivery_id)
                assert compacted.payload == b"" and compacted.payload_digest is not None
    assert publish(client, 1, "alice", body).status_code == 200
    bob_state = peer.join_group(first.welcome, key.private_package, TrustedIdentity(b"alice", founder.signing_public_key))

    invitation, key = prepare_invitation(client, "bob", "charlie", guest)
    assert claim(client, invitation, "alice").status_code == 404
    second = peer.add_member(bob_state, key.public_package, TrustedIdentity(b"charlie", guest.signing_public_key))
    old, new = ["alice", "bob"], ["alice", "bob", "charlie"]
    body = publication(second.commit, old, new, invitation=invitation, welcome=second.welcome)
    assert publish(client, 2, "alice", body).status_code == 403
    for forged in (
        replace(second.commit, group_id="another"),
        replace(second.commit, epoch=0),
        replace(second.commit, signature=bytes(64)),
    ):
        broken = publication(forged, old, new, invitation=invitation, welcome=second.welcome)
        assert publish(client, 2, "bob", broken).status_code == 422
    other_key, = guest.generate_key_packages()
    wrong_add = peer.add_member(
        bob_state, other_key.public_package, TrustedIdentity(b"charlie", guest.signing_public_key),
    )
    broken = publication(wrong_add.commit, old, new, invitation=invitation, welcome=wrong_add.welcome)
    assert publish(client, 2, "bob", broken).status_code == 422
    wrong_roster = publication(second.commit, old, ["bob", "alice", "charlie"], invitation=invitation, welcome=second.welcome)
    assert publish(client, 2, "bob", wrong_roster).status_code == 422
    wrong_action = publication(second.commit, old, old)
    assert publish(client, 2, "bob", wrong_action).status_code == 422
    assert snapshots(engine) == {0: ["alice"], 1: ["alice", "bob"]}
    assert publish(client, 2, "bob", body).status_code == 200
    assert publish(client, 2, "bob", body | {"previous_message_count": 1}).status_code == 409
    assert publish(client, 2, "bob", body).status_code == 200
    alice_state = founder.merge_commit(first.state, founder.process_commit(first.state, second.commit))
    inbox = client.get(INBOX, headers=auth("charlie"))
    item, = TypeAdapter(list[MembershipInboxItem]).validate_json(inbox.content)
    assert item.kind == "welcome" and item.committer_user_id == "bob"
    assert item.committer_signing_public_key_b64 == peer.signing_public_key
    charlie_state = guest.join_group(
        decode_welcome(item.payload), key.private_package, TrustedIdentity(b"bob", peer.signing_public_key),
    )
    assert charlie_state.own_leaf_index == 2 and charlie_state.policy == "equal-member"

    stripped: list[str | None] = [None, "bob", "charlie"]
    removal = [peer.remove_member(second.state, 0) for _ in range(2)]
    wrong_target = publication(removal[0].commit, new, ["alice", "bob", None])
    assert publish(client, 3, "bob", wrong_target).status_code == 422
    contenders = [publication(result.commit, new, stripped) for result in removal]
    responses = race(lambda i: publish(client, 3, "bob", contenders[i]))
    assert sorted(response.status_code for response in responses) == [200, 409]
    assert next(response for response in responses if response.status_code == 409).headers[
        "X-Archive-Rejection"
    ] == "epoch-changed"
    winner = next(i for i, response in enumerate(responses) if response.status_code == 200)
    assert publish(client, 3, "bob", contenders[winner]).status_code == 200
    accepted = removal[winner]
    founder.verify_removal(alice_state, accepted.commit)
    charlie_state = guest.merge_commit(charlie_state, guest.process_commit(charlie_state, accepted.commit))
    assert charlie_state.own_leaf_index == 2 and charlie_state.member_signing_keys[0] is None
    assert client.put(f"{GROUP}/messages/{uuid4()}", headers=auth("alice"), json=packet(3)).status_code == 403

    bob_state = accepted.state
    for _ in range(7):
        sent = peer.encrypt_message(bob_state, "post-removal")
        bob_state = sent.state
        received = guest.decrypt_message(charlie_state, sent.envelope)
        assert received.plaintext == "post-removal"
        charlie_state = received.state
        with pytest.raises(ValueError):
            _ = founder.decrypt_message(alice_state, sent.envelope)

    bob_rotation = peer.rotate_epoch(bob_state)
    charlie_rotation = guest.rotate_epoch(charlie_state)
    assert publish(client, 4, "bob", publication(bob_rotation.commit, stripped, stripped)).status_code == 409
    assert publish(client, 4, "alice", publication(bob_rotation.commit, stripped, stripped)).status_code == 403
    assert publish(client, 4, "charlie", publication(bob_rotation.commit, stripped, stripped)).status_code == 403
    for _ in range(7):
        assert client.put(f"{GROUP}/messages/{uuid4()}", headers=auth("bob"), json=packet(3)).status_code == 200
    rotations = (bob_rotation, charlie_rotation)
    publishers = ("bob", "charlie")
    attempts = [publication(result.commit, stripped, stripped, message_count=7) for result in rotations]
    responses = race(lambda i: publish(client, 4, publishers[i], attempts[i]))
    assert sorted(response.status_code for response in responses) == [200, 409]
    winner = next(i for i, response in enumerate(responses) if response.status_code == 200)
    assert publish(client, 4, publishers[winner], attempts[winner]).status_code == 200
    rotation = rotations[winner]
    if winner == 0:
        charlie_state = guest.merge_commit(charlie_state, guest.process_commit(charlie_state, rotation.commit))
    else:
        charlie_state = rotation.state
    assert charlie_state.own_leaf_index == 2 and charlie_state.member_signing_keys[0] is None

    with Session(engine) as db, db.begin():
        assert db.get_one(ChatGroup, "demo").founder_user_id == "alice"
        saved = db.get_one(GroupEpoch, ("demo", 4))
        assert saved.transcript_hash == rotation.state.transcript_hash and saved.committer_user_id == publishers[winner]
        db.get_one(BrowserDevice, "charlie").revoked_at = datetime.now(UTC)
    revoke = guest.remove_member(charlie_state, 1)
    denied = publication(revoke.commit, stripped, [None, None, "charlie"])
    assert publish(client, 5, "charlie", denied).status_code == 403
    assert client.get(f"{GROUP}/messages/status", headers=auth("charlie")).status_code == 403
    assert snapshots(engine) == {
        0: ["alice"], 1: ["alice", "bob"], 2: ["alice", "bob", "charlie"], 3: ["bob", "charlie"],
        4: ["bob", "charlie"],
    }


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_account_invitation_can_be_completed_by_another_member(
    client: TestClient, engine: Engine, alice: ClientAccount, bob: ClientAccount,
) -> None:
    guest = ClientAccount("guest", "Guest")
    sibling = ClientAccount("sibling", "Sibling")
    with Session(engine) as db:
        for device in (guest, sibling):
            register_test_account(db, device)
    for device_id in ("alice", "bob"):
        _ = browser_account(engine, device_id)
    recipient_account = uuid4()
    with Session(engine) as db, db.begin():
        db.add(BrowserAccount(account_id=recipient_account, username="guest-account", password_hash=b"h", password_salt=b"s"))
        db.flush()
        low, high = sorted((db.get_one(BrowserDevice, "alice").account_id, recipient_account))
        db.add(Friendship(account_low=low, account_high=high))
        for device in (guest, sibling):
            db.add(BrowserDevice(device_id=device.user_id, account_id=recipient_account,
                                 signing_public_key=device.signing_key.public_key().public_bytes_raw(), group_approved=True))

    founder, peer, receiver = alice.security(), bob.security(), guest.security()
    genesis = founder.create_group("demo", "Chat")
    assert register_equal(client, genesis.ratchet_tree.get_leaf(0).public_key).status_code == 200
    pair_id, pair_key = prepare_invitation(client, "alice", "bob", peer)
    pair = founder.add_member(genesis, pair_key.public_package, TrustedIdentity(b"bob", peer.signing_public_key))
    initial = publication(pair.commit, ["alice"], ["alice", "bob"], invitation=pair_id, welcome=pair.welcome)
    assert publish(client, 1, "alice", initial).status_code == 200
    peer_state = peer.join_group(pair.welcome, pair_key.private_package, TrustedIdentity(b"alice", founder.signing_public_key))

    invite_response = client.post(GROUP + "/invitations", headers=auth("alice"),
                                  json={"invitee_account_id": str(recipient_account)})
    assert invite_response.status_code == 201
    invitation_id = InvitationResponse.model_validate_json(invite_response.content).invitation_id
    assert claim(client, invitation_id, "bob").status_code == 404
    key, = receiver.generate_key_packages()
    payload = PublicKeyPackagePayload.model_validate(key.public_package, from_attributes=True).model_dump(mode="json")
    assert accept(client, invitation_id, payload, "guest").status_code == 200
    assert accept(client, invitation_id, payload, "sibling").status_code == 409
    assert claim(client, invitation_id, "sibling").status_code == 403
    with Session(engine) as db, db.begin():
        saved = db.get_one(GroupInvitation, invitation_id)
        saved.created_at = datetime.now(UTC) - timedelta(days=2)
        saved.expires_at = datetime.now(UTC) - timedelta(days=1)

    responses = race(lambda i: claim(client, invitation_id, ("alice", "bob")[i]))
    assert [response.status_code for response in responses] == [200, 200]
    assert responses[0].json() == responses[1].json()
    approved = InvitationClaimResponse.model_validate_json(responses[1].content)
    assert approved.invitee_user_id == "guest"
    assert approved.key_package.model_dump(mode="json") == payload
    assert claim(client, invitation_id, "bob").json() == responses[1].json()

    addition = peer.add_member(peer_state, key.public_package, TrustedIdentity(b"guest", receiver.signing_public_key))
    old = ["alice", "bob"]
    new = [*old, "guest"]
    committed = publication(addition.commit, old, new, invitation=invitation_id, welcome=addition.welcome)
    assert publish(client, 2, "guest", committed).status_code == 403
    assert publish(client, 2, "bob", committed | {"member_user_ids": [*old, "sibling"]}).status_code == 409
    assert publish(client, 2, "bob", committed).status_code == 200
    assert publish(client, 2, "bob", committed).status_code == 200
    competing = founder.add_member(pair.state, key.public_package, TrustedIdentity(b"guest", receiver.signing_public_key))
    loser = publish(client, 2, "alice", publication(
        competing.commit, old, new, invitation=invitation_id, welcome=competing.welcome,
    ))
    assert loser.status_code == 409 and loser.headers["X-Archive-Rejection"] == "epoch-changed"
    assert InvitationClaimResponse.model_validate_json(claim(client, invitation_id, "alice").content).completed is True

    path = f"/api/invitations/{invitation_id}"
    completion = InvitationResponse.model_validate_json(client.get(path, headers=auth("guest")).content)
    assert (completion.status, completion.joined_epoch, completion.committer_user_id) == ("completed", 2, "bob")
    assert completion.committer_signing_public_key_b64 == encode_binary(peer.signing_public_key)
    other = InvitationResponse.model_validate_json(client.get(path, headers=auth("sibling")).content)
    assert other.committer_signing_public_key_b64 is None
    assert client.get(INBOX, headers=auth("sibling")).json() == []
