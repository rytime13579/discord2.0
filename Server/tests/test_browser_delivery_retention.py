from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from Server.models import BrowserAccount, BrowserDevice, BrowserSession, GroupEpoch, MembershipDelivery, Message, User
from Server.services import browser_auth

from .client_account import ClientAccount
from .test_group_invitations import claimed_invitation, new_group
from .test_message_archive import packet
from .test_user_directory_and_key_packages import (
    alice as alice, auth, bob as bob, client as client, engine as engine, register_test_account,
)


pytestmark = pytest.mark.parametrize("engine", ["postgres"], indirect=True)
GROUP = "/api/groups/demo"
INBOX = "/api/membership-inbox"


def browser_account(engine: Engine, *users: str) -> UUID:
    account_id = uuid4()
    with Session(engine) as db, db.begin():
        db.add(BrowserAccount(account_id=account_id, username=f"browser-{users[0]}", password_hash=b"hash", password_salt=b"salt"))
        db.flush()
        for user_id in users:
            key = db.get_one(User, user_id).signing_public_key
            db.add(BrowserDevice(account_id=account_id, device_id=user_id, signing_public_key=key, group_approved=True))
    return account_id


def delivery(recipient: str, kind: str, payload: str) -> dict[str, str]:
    return {
        "delivery_id": str(uuid4()), "recipient_user_id": recipient, "kind": kind, "payload": payload,
    }


def publication(
    leaves: list[str | None], *deliveries: dict[str, str], invitation: UUID | None = None,
) -> dict[str, object]:
    return {
        "member_user_ids": [user for user in leaves if user is not None],
        "invitation_id": str(invitation) if invitation else None,
        "previous_message_count": 1,
        "membership": {"leaf_user_ids": leaves, "deliveries": deliveries},
    }


def ack(client: TestClient, user: str, item: dict[str, str]) -> int:
    response = client.put(f"{INBOX}/{item['delivery_id']}/ack", headers=auth(user))
    return response.status_code


def upload(client: TestClient, epoch: int) -> UUID:
    message_id = uuid4()
    assert client.put(f"{GROUP}/messages/{message_id}", headers=auth("alice"), json=packet(epoch)).status_code == 200
    return message_id


def test_browser_batch_prunes_after_the_original_roster_acks_in_order(
    client: TestClient, bob: ClientAccount, engine: Engine,
) -> None:
    charlie = ClientAccount("charlie", "Charlie")
    with Session(engine) as db:
        register_test_account(db, charlie)
    account_id = browser_account(engine, "alice", "bob", "charlie")
    new_group(client)
    original = upload(client, 0)
    first_invite = claimed_invitation(client, "demo", bob)
    first_commit = delivery("alice", "commit", "YWJj")
    bob_welcome = delivery("bob", "welcome", "ZGVm")
    add_bob = publication(["alice", "bob"], first_commit, bob_welcome, invitation=first_invite)
    legacy_add = publication(["alice", "bob"], bob_welcome, invitation=first_invite)
    outdated = client.put(f"{GROUP}/epochs/1", headers=auth("alice"), json=legacy_add)
    assert outdated.status_code == 409
    assert outdated.headers["X-Archive-Rejection"] == "publication-upgrade"
    assert client.put(f"{GROUP}/epochs/1", headers=auth("alice"), json=add_bob).status_code == 200
    assert client.get(f"{GROUP}/epochs/0/messages", headers=auth("bob")).status_code == 403
    assert ack(client, "alice", first_commit) == 204
    assert client.get(f"{GROUP}/epochs/0/messages", headers=auth("alice")).status_code == 410
    assert client.put(f"{GROUP}/epochs/1", headers=auth("alice"), json=add_bob).status_code == 200
    assert client.put(f"{GROUP}/messages/{original}", headers=auth("alice"), json=packet(0)).status_code == 200
    assert client.put(f"{GROUP}/messages/{original}", headers=auth("alice"),
                      json={**packet(0), "ciphertext": "ZGVm"}).status_code == 409
    assert client.get(INBOX, headers=auth("bob")).json()[0]["payload"] == bob_welcome["payload"]

    retained = upload(client, 1)
    second_invite = claimed_invitation(client, "demo", charlie)
    founder_commit = delivery("alice", "commit", "Y29tbWl0")
    bob_commit = delivery("bob", "commit", "Y29tbWl0")
    charlie_welcome = delivery("charlie", "welcome", "YWJj")
    add_charlie = publication(["alice", "bob", "charlie"], founder_commit, bob_commit, charlie_welcome,
                              invitation=second_invite)
    assert client.put(f"{GROUP}/epochs/2", headers=auth("alice"), json=add_charlie).status_code == 200
    assert ack(client, "bob", bob_commit) == 409
    assert ack(client, "bob", bob_welcome) == 204
    assert client.get(f"{GROUP}/epochs/1/messages", headers=auth("charlie")).status_code == 403
    with Session(engine) as db, db.begin():
        db.add(BrowserSession(session_id=uuid4(), account_id=account_id, device_id="bob", token_digest=b"x" * 32,
                              expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    assert ack(client, "alice", founder_commit) == 204
    with Session(engine) as db:
        batch = db.get_one(GroupEpoch, ("demo", 1))
        envelope = db.get_one(Message, ("demo", retained))
        assert not batch.delivery_pruned and envelope.ciphertext
        assert db.get_one(MembershipDelivery, UUID(founder_commit["delivery_id"])).payload == b"commit"

    with ThreadPoolExecutor(max_workers=3) as pool:
        acknowledgments = [
            pool.submit(ack, client, "bob", bob_commit),
            pool.submit(ack, client, "bob", bob_commit),
            pool.submit(ack, client, "alice", founder_commit),
        ]
        assert [result.result() for result in acknowledgments] == [204, 204, 204]
    with Session(engine) as db:
        assert db.get_one(GroupEpoch, ("demo", 1)).delivery_pruned
        envelope = db.get_one(Message, ("demo", retained))
        assert envelope.payload_digest is not None and envelope.ciphertext == envelope.encrypted_sender_data == b""
        assert db.get_one(MembershipDelivery, UUID(founder_commit["delivery_id"])).payload == b""
        assert db.get_one(MembershipDelivery, UUID(charlie_welcome["delivery_id"])).payload == b"abc"
    assert client.put(f"{GROUP}/epochs/2", headers=auth("alice"), json=add_charlie).status_code == 200
    altered = publication(["alice", "bob", "charlie"], founder_commit, {**bob_commit, "payload": "ZGVm"},
                          charlie_welcome, invitation=second_invite)
    assert client.put(f"{GROUP}/epochs/2", headers=auth("alice"), json=altered).status_code == 409


def test_revocation_releases_retention_and_blocks_upload_until_a_remove_commit(
    client: TestClient, bob: ClientAccount, engine: Engine,
) -> None:
    account_id = browser_account(engine, "alice", "bob")
    new_group(client)
    _ = upload(client, 0)
    invitation = claimed_invitation(client, "demo", bob)
    founder_add = delivery("alice", "commit", "YWJj")
    welcome = delivery("bob", "welcome", "YWJj")
    add = publication(["alice", "bob"], founder_add, welcome, invitation=invitation)
    assert client.put(f"{GROUP}/epochs/1", headers=auth("alice"), json=add).status_code == 200
    assert ack(client, "alice", founder_add) == 204
    assert ack(client, "bob", welcome) == 204

    for _ in range(7):
        _ = upload(client, 1)
    founder_rotate = delivery("alice", "rotation", "cm90YXRl")
    bob_rotate = delivery("bob", "rotation", "cm90YXRl")
    rotate = publication(["alice", "bob"], founder_rotate, bob_rotate)
    rotate["previous_message_count"] = 7
    assert client.put(f"{GROUP}/epochs/2", headers=auth("alice"), json=rotate).status_code == 200
    assert ack(client, "alice", founder_rotate) == 204
    assert client.get(f"{GROUP}/epochs/1/messages", headers=auth("alice")).status_code == 200
    _ = upload(client, 2)

    with Session(engine) as db, db.begin():
        # Revocation is the explicit persistent event, independent of session lifetime.
        browser_auth.revoke(db, account_id, "bob")
        assert db.get_one(BrowserDevice, "bob").revoked_at is not None
    assert client.get(f"{GROUP}/epochs/1/messages", headers=auth("alice")).status_code == 410
    assert client.get(f"{GROUP}/epochs/2/messages", headers=auth("alice")).json()["revoked_device_ids"] == ["bob"]
    blocked = client.put(f"{GROUP}/messages/{uuid4()}", headers=auth("alice"), json=packet(2))
    assert blocked.status_code == 409
    assert blocked.headers["X-Archive-Rejection"] == "removal-required"
    assert client.get(f"{GROUP}/epochs/2/messages", headers=auth("bob")).status_code == 403
    wrong_transition = client.put(f"{GROUP}/epochs/3", headers=auth("alice"), json=publication(
        ["alice", "bob"], delivery("alice", "rotation", "cm90YXRl"), delivery("bob", "rotation", "cm90YXRl"),
    ))
    assert wrong_transition.status_code == 409
    assert wrong_transition.headers["X-Archive-Rejection"] == "removal-required"

    founder_remove = delivery("alice", "commit", "cmVtb3Zl")
    removal = delivery("bob", "removed", "")
    remove = publication(["alice", None], founder_remove, removal)
    assert client.put(f"{GROUP}/epochs/3", headers=auth("alice"), json=remove).status_code == 200
    assert ack(client, "alice", founder_remove) == 204
    assert client.get(f"{GROUP}/epochs/2/messages", headers=auth("alice")).status_code == 410
    _ = upload(client, 3)
    with Session(engine) as db:
        saved = db.get_one(MembershipDelivery, UUID(removal["delivery_id"]))
        assert saved.kind == "removed" and saved.payload == b"" and not saved.acknowledged
        revoked_at = db.get_one(BrowserDevice, "bob").revoked_at
        assert revoked_at is not None and revoked_at <= datetime.now(UTC)
