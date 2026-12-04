from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import TypeAdapter
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from Server.models import EpochMember, GroupEpoch, GroupInvitation, MembershipDelivery

from Server.schemas.membership_delivery import MembershipInboxItem

from .client_account import ClientAccount
from .test_group_invitations import claimed_invitation, new_group
from .test_message_archive import packet
from .test_user_directory_and_key_packages import (
    alice as alice, auth, bob as bob, client as client, engine as engine, register_test_account,
)

pytestmark = pytest.mark.parametrize("engine", ["postgres"], indirect=True)


def test_inbox_is_atomic_recipient_scoped_and_replayable(client: TestClient, bob: ClientAccount, engine: Engine) -> None:
    inbox = "/api/membership-inbox"
    new_group(client)
    invitation = claimed_invitation(client, "demo", bob)
    delivery_id = str(uuid4())
    artifact = {
        "delivery_id": delivery_id, "recipient_user_id": "bob", "kind": "welcome", "payload": "YWJj",
    }
    base = {"member_user_ids": ["alice", "bob"], "invitation_id": str(invitation)}
    epoch = "/api/groups/demo/epochs/1"

    def publish(item: dict[str, str]) -> int:
        return client.put(epoch, headers=auth("alice"), json={
            **base, "membership": {"leaf_user_ids": ["alice", "bob"], "deliveries": [item]},
        }).status_code

    assert publish({**artifact, "recipient_user_id": "alice"}) == 422
    with Session(engine) as db:
        assert db.get(GroupEpoch, ("demo", 1)) is None
        approved = db.get(GroupInvitation, invitation)
        assert approved is not None and approved.status == "claimed"
        assert db.scalar(select(func.count()).select_from(MembershipDelivery)) == 0

    assert publish(artifact) == 200
    assert publish(artifact) == 200
    assert publish({**artifact, "payload": "ZGVm"}) == 409
    with Session(engine) as db:
        assert db.get(GroupEpoch, ("demo", 1)) is not None
        completed = db.get(GroupInvitation, invitation)
        assert completed is not None and completed.status == "completed"

    expected = [{
        **artifact, "leaf_user_ids": ["alice", "bob"], "epoch": 1, "group_id": "demo",
        "group_name": "demo", "founder_user_id": "alice", "invitation_id": str(invitation),
        "package_id": completed.package_id,
    }]
    assert client.get(inbox).status_code == 401
    assert client.get(inbox, headers=auth("alice")).json() == []
    assert client.get(inbox, headers=auth("bob")).json() == expected
    assert client.get(inbox, headers=auth("bob")).json() == expected
    ack = f"{inbox}/{delivery_id}/ack"
    assert client.put(ack, headers=auth("alice")).status_code == 404
    assert client.put(ack, headers=auth("bob")).status_code == 204
    assert client.put(ack, headers=auth("bob")).status_code == 204
    assert client.get(inbox, headers=auth("bob")).json() == []
    assert publish(artifact) == 200
    assert client.get(inbox, headers=auth("bob")).json() == []

    removal = {"delivery_id": str(uuid4()), "recipient_user_id": "bob", "kind": "removed", "payload": ""}
    next_epoch = "/api/groups/demo/epochs/2"

    def remove(item: dict[str, str]) -> int:
        return client.put(next_epoch, headers=auth("alice"), json={
            "member_user_ids": ["alice"],
            "membership": {"leaf_user_ids": ["alice", None], "deliveries": [item]},
        }).status_code

    assert remove({**removal, "payload": "YWJj"}) == 422
    assert remove({**removal, "delivery_id": delivery_id}) == 409
    assert remove(removal) == 200
    assert client.get(inbox, headers=auth("bob")).json() == [{
        **removal, "leaf_user_ids": ["alice", None], "epoch": 2, "group_id": "demo",
        "group_name": "demo", "founder_user_id": "alice", "invitation_id": None, "package_id": None,
    }]


def test_publication_requires_the_founder_to_have_drained_the_archive(
    client: TestClient, bob: ClientAccount, engine: Engine,
) -> None:
    new_group(client)
    invitation = claimed_invitation(client, "demo", bob)
    assert client.put(f"/api/groups/demo/messages/{uuid4()}", headers=auth("alice"), json=packet(0)).status_code == 200
    body = {
        "member_user_ids": ["alice", "bob"], "invitation_id": str(invitation), "previous_message_count": 0,
        "membership": {"leaf_user_ids": ["alice", "bob"], "deliveries": [{
            "delivery_id": str(uuid4()), "recipient_user_id": "bob", "kind": "welcome", "payload": "YWJj",
        }]},
    }
    path = "/api/groups/demo/epochs/1"
    response = client.put(path, headers=auth("alice"), json=body)
    assert response.status_code == 409
    assert response.headers["X-Archive-Rejection"] == "epoch-changed"
    with Session(engine) as db:
        assert db.get(GroupEpoch, ("demo", 1)) is None
        assert db.get_one(GroupInvitation, invitation).status == "claimed"
    body["previous_message_count"] = 1
    assert client.put(path, headers=auth("alice"), json=body).status_code == 200
    assert client.put(path, headers=auth("alice"), json=body).status_code == 200


def test_continuing_members_get_commits_and_rotation_preserves_vacancy(
    client: TestClient, bob: ClientAccount, engine: Engine,
) -> None:
    charlie = ClientAccount("charlie", "Charlie")
    with Session(engine) as db:
        register_test_account(db, charlie)
    inbox = "/api/membership-inbox"
    inbox_items = TypeAdapter(list[MembershipInboxItem])

    def publish(
        epoch: int, leaves: list[str | None], drafts: list[dict[str, str]],
        invitation: UUID | None = None,
    ) -> int:
        return client.put(f"/api/groups/demo/epochs/{epoch}", headers=auth("alice"), json={
            "member_user_ids": [user for user in leaves if user is not None],
            "invitation_id": str(invitation) if invitation else None,
            "membership": {"leaf_user_ids": leaves, "deliveries": drafts},
        }).status_code

    def delivery(user: str, kind: str, payload: str) -> dict[str, str]:
        return {"delivery_id": str(uuid4()), "recipient_user_id": user, "kind": kind, "payload": payload}

    def received(user: str) -> list[MembershipInboxItem]:
        response = client.get(inbox, headers=auth(user))
        assert response.status_code == 200
        return inbox_items.validate_json(response.content)

    new_group(client)
    invitation = claimed_invitation(client, "demo", bob)
    bob_welcome = delivery("bob", "welcome", "MQ==")
    assert publish(1, ["alice", "bob"], [bob_welcome], invitation) == 200
    invitation = claimed_invitation(client, "demo", charlie)
    leaves: list[str | None] = ["alice", "bob", "charlie"]
    welcome = delivery("charlie", "welcome", "Mg==")
    add_commit = delivery("bob", "commit", "YWRk")
    assert publish(2, leaves, [welcome], invitation) == 422
    assert publish(2, leaves, [welcome, add_commit | {"delivery_id": bob_welcome["delivery_id"]}], invitation) == 409
    with Session(engine) as db:
        assert db.get(GroupEpoch, ("demo", 2)) is None
        assert db.get_one(GroupInvitation, invitation).status == "claimed"
        assert db.get(MembershipDelivery, UUID(welcome["delivery_id"])) is None
    assert publish(2, leaves, [welcome, add_commit], invitation) == 200
    with Session(engine) as db:
        assert db.get_one(GroupInvitation, invitation).joined_epoch == 2
        assert set(db.scalars(select(EpochMember.user_id).where(
            EpochMember.group_id == "demo", EpochMember.epoch == 2,
        ))) == set(leaves)
    assert [(item.kind, item.payload) for item in received("bob") if item.epoch == 2] == [("commit", b"add")]
    assert [(item.kind, item.payload) for item in received("charlie")] == [("welcome", b"2")]

    removed = delivery("bob", "removed", "")
    removal_commit = delivery("charlie", "commit", "cmVtb3Zl")
    vacancy = ["alice", None, "charlie"]
    assert publish(3, vacancy, [removed, removal_commit]) == 200
    assert [(item.kind, item.payload) for item in received("bob") if item.epoch == 3] == [("removed", b"")]
    assert [(item.kind, item.payload) for item in received("charlie") if item.epoch == 3] == [("commit", b"remove")]

    for _ in range(7):
        assert client.put(f"/api/groups/demo/messages/{uuid4()}", headers=auth("alice"),
                          json=packet(3)).status_code == 200
    rotation = delivery("charlie", "rotation", "cm90YXRl")
    assert publish(4, ["alice", "charlie", None], [rotation]) == 422
    assert publish(4, vacancy, [rotation]) == 200
    item, = [item for item in received("charlie") if item.epoch == 4]
    assert item.kind == "rotation" and item.payload == b"rotate" and item.leaf_user_ids == vacancy
    assert not any(item.epoch == 4 for item in received("bob"))
    ack = f"{inbox}/{item.delivery_id}/ack"
    assert client.put(ack, headers=auth("bob")).status_code == 404
    assert client.put(ack, headers=auth("charlie")).status_code == 204
    assert publish(4, vacancy, [rotation]) == 200
    assert not any(item.epoch == 4 for item in received("charlie"))
