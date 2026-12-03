from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from Security.models.user import User as ClientUser
from Server.models import ChatGroup, Message
from Server.schemas.archive_receipt import ArchiveReceipt
from Server.schemas.membership_delivery import MembershipInboxItem
from Server.schemas.transcript_entry import TranscriptEntry
from pydantic import TypeAdapter
from .test_user_directory_and_key_packages import (
    alice as alice, auth, bob as bob, client as client, engine as engine, register,
)
from .test_group_invitations import claimed_invitation

GROUP = "/api/groups/demo"
MESSAGES = GROUP + "/messages"
FIRST = UUID("00000000-0000-4000-8000-000000000001")


def packet(epoch: int = 0) -> dict[str, str | int]:
    return {
        "epoch": epoch,
        "encrypted_sender_data": b64encode(b"\x00\xfb\xffsender").decode("ascii"),
        "ciphertext": b64encode(b"cipher\x00\xfe\xff").decode("ascii"),
    }


def setup_group(c: TestClient) -> None:
    register(c, "alice")
    register(c, "bob")
    assert c.put(GROUP, headers=auth("alice"), json={"group_name": "Chat"}).status_code == 200


def publish(c: TestClient, epoch: int, members: list[str], invitation_id: UUID | None = None) -> None:
    response = c.put(f"{GROUP}/epochs/{epoch}", headers=auth("alice"),
                     json={"member_user_ids": members, "invitation_id": str(invitation_id) if invitation_id else None})
    assert response.status_code == 200


def test_routes_authentication_and_validation(client: TestClient) -> None:
    schema = client.get("/openapi.json")
    base = "/api/groups/{group_id}/messages"
    assert "get" in schema.json()["paths"][base]
    assert "put" in schema.json()["paths"][base + "/{message_ref}"]
    assert "get" in schema.json()["paths"][base + "/{message_ref}"]
    path = f"{MESSAGES}/{FIRST}"
    for headers in ({}, auth("invalid"), {"X-Demo-Key": "legacy-demo-key"}):
        assert client.put(path, headers=headers, json=packet()).status_code == 401
        assert client.get(MESSAGES, headers=headers).status_code == 401
        assert client.get(MESSAGES + "/1", headers=headers).status_code == 401
    headers = auth("alice")
    for field in ("ciphertext", "encrypted_sender_data"):
        for value in ("", "%%%", "_w=="):
            assert client.put(path, headers=headers, json=packet() | {field: value}).status_code == 422
    assert client.put(path, headers=headers, json=packet(-1)).status_code == 422
    assert client.put(MESSAGES + "/invalid", headers=headers, json=packet()).status_code == 422
    assert client.get(MESSAGES + "/0", headers=headers).status_code == 422
    assert client.put(path, headers=headers, json=packet()).status_code == 404


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_upload_retries_preserve_bytes_and_counter(client: TestClient, engine: Engine, bob: ClientUser) -> None:
    setup_group(client)
    headers = auth("alice")
    path = f"{MESSAGES}/{FIRST}"
    receipt = {"group_id": "demo", "message_id": str(FIRST), "transcript_index": 1}
    for _ in range(2):
        response = client.put(path, headers=headers, json=packet())
        assert response.status_code == 200
        assert response.json() == receipt
    publish(client, 1, ["alice", "bob"], claimed_invitation(client, "demo", bob))
    for changed in (packet(1), packet() | {"ciphertext": "YQ=="},
                    packet() | {"encrypted_sender_data": "YQ=="}):
        assert client.put(path, headers=headers, json=changed).status_code == 409
    assert client.put(path, headers=auth("bob"), json=packet()).status_code == 403
    assert client.put(path, headers=headers, json=packet(2)).status_code == 404
    fetched = client.get(MESSAGES + "/1", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json() == receipt | packet()
    with Session(engine) as db:
        row = db.scalars(select(Message)).one()
        assert (row.encrypted_sender_data, row.ciphertext) == (b"\x00\xfb\xffsender", b"cipher\x00\xfe\xff")
        assert db.get_one(ChatGroup, "demo").next_transcript_index == 2


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_current_and_historical_access_and_group_scope(client: TestClient, bob: ClientUser) -> None:
    setup_group(client)
    alice_headers, bob_headers = auth("alice"), auth("bob")
    second = uuid4()
    assert client.put(f"{MESSAGES}/{FIRST}", headers=alice_headers, json=packet()).status_code == 200
    publish(client, 1, ["alice", "bob"], claimed_invitation(client, "demo", bob))
    assert client.put(f"{MESSAGES}/{second}", headers=alice_headers, json=packet(1)).status_code == 200
    assert client.get(MESSAGES, headers=bob_headers).json() == [
        {"transcript_index": 2, "message_id": str(second), "epoch": 1}
    ]
    assert client.get(MESSAGES + "/1", headers=bob_headers).status_code == 404
    assert client.get(MESSAGES + "/2", headers=bob_headers).status_code == 200
    assert client.get(MESSAGES, headers=alice_headers).json() == [
        {"transcript_index": 1, "message_id": str(FIRST), "epoch": 0},
        {"transcript_index": 2, "message_id": str(second), "epoch": 1},
    ]

    other = "/api/groups/other"
    assert client.put(other, headers=bob_headers, json={"group_name": "Other"}).status_code == 200
    assert client.get(other + "/messages/1", headers=bob_headers).status_code == 404
    assert client.put(f"{other}/messages/{FIRST}", headers=bob_headers, json=packet(1)).status_code == 404
    publish(client, 2, ["alice"])
    for suffix in ("", "/1", "/2", "/999"):
        assert client.get(MESSAGES + suffix, headers=bob_headers).status_code == 403
    assert client.put(f"{MESSAGES}/{uuid4()}", headers=bob_headers, json=packet(2)).status_code == 403
    # A closed epoch permits exact retries and rejects new IDs.
    rejected = client.put(f"{MESSAGES}/{uuid4()}", headers=bob_headers, json=packet(1))
    assert rejected.status_code == 409 and rejected.headers["X-Archive-Rejection"] == "epoch-closed"
    assert client.put(f"{MESSAGES}/{second}", headers=bob_headers, json=packet(1)).status_code == 200
    second_epoch = client.get(MESSAGES + "/status?epoch=1", headers=alice_headers)
    assert second_epoch.status_code == 200 and second_epoch.json()["accepted"] == 1
    third = uuid4()
    next_entry = client.put(f"{MESSAGES}/{third}", headers=alice_headers, json=packet(2))
    assert next_entry.status_code == 200 and next_entry.json()["transcript_index"] == 3
    assert client.get(MESSAGES, headers=bob_headers).status_code == 403
    assert client.get(MESSAGES, headers=alice_headers).json()[-1] == {
        "transcript_index": 3, "message_id": str(third), "epoch": 2,
    }


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_concurrent_allocations_and_identical_retries(client: TestClient, engine: Engine) -> None:
    setup_group(client)

    def allocate(ids: tuple[UUID, UUID]) -> list[int]:
        gate = Barrier(2)

        def send(message_id: UUID) -> int:
            _ = gate.wait(timeout=5)
            response = client.put(f"{MESSAGES}/{message_id}", headers=auth("alice"), json=packet())
            assert response.status_code == 200
            return ArchiveReceipt.model_validate_json(response.content).transcript_index

        with ThreadPoolExecutor(max_workers=2) as pool:
            return sorted(pool.map(send, ids))

    assert allocate((uuid4(), uuid4())) == [1, 2]
    shared = uuid4()
    assert allocate((shared, shared)) == [3, 3]
    with Session(engine) as db:
        assert list(db.scalars(select(Message.transcript_index).order_by(Message.transcript_index))) == [1, 2, 3]
        assert db.get_one(Message, ("demo", shared)).transcript_index == 3
        assert db.get_one(ChatGroup, "demo").next_transcript_index == 4


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_seventh_slot_race_and_atomic_rotation(client: TestClient, bob: ClientUser) -> None:
    setup_group(client)
    invitation = claimed_invitation(client, "demo", bob)
    welcome = {"delivery_id": str(uuid4()), "recipient_user_id": "bob", "kind": "welcome", "payload": "eA=="}
    assert client.put(f"{GROUP}/epochs/1", headers=auth("alice"), json={
        "member_user_ids": ["alice", "bob"], "invitation_id": str(invitation),
        "membership": {"leaf_user_ids": ["alice", "bob"], "deliveries": [welcome]},
    }).status_code == 200
    for _ in range(6):
        assert client.put(f"{MESSAGES}/{uuid4()}", headers=auth("alice"), json=packet(1)).status_code == 200
    gate = Barrier(2)

    def send(user: str) -> tuple[str, UUID, int, str | None]:
        mid = uuid4()
        _ = gate.wait(timeout=5)
        response = client.put(f"{MESSAGES}/{mid}", headers=auth(user), json=packet(1))
        return user, mid, response.status_code, response.headers.get("X-Archive-Rejection")

    with ThreadPoolExecutor(max_workers=2) as pool:
        winner, loser = sorted(pool.map(send, ("alice", "bob")), key=lambda item: item[2])
    assert winner[2:] == (200, None) and loser[2:] == (409, "epoch-full")

    rotation = {"delivery_id": str(uuid4()), "recipient_user_id": "bob", "kind": "rotation", "payload": "cg=="}
    epoch = f"{GROUP}/epochs/2"

    def rotate(members: list[str], leaves: list[str | None], caller: str = "alice") -> int:
        return client.put(epoch, headers=auth(caller), json={
            "member_user_ids": members, "membership": {"leaf_user_ids": leaves, "deliveries": [rotation]},
        }).status_code

    assert rotate(["alice", "bob"], ["alice", "bob"], "bob") == 403
    assert rotate(["alice"], ["alice", None]) == 422
    assert rotate(["alice", "bob"], ["bob", "alice"]) == 422
    status = MESSAGES + "/status"
    assert client.get(status, headers=auth("bob")).json()["active_epoch"] == 1
    inbox = "/api/membership-inbox"
    inbox_adapter = TypeAdapter(list[MembershipInboxItem])
    assert [item.kind for item in inbox_adapter.validate_json(
        client.get(inbox, headers=auth("bob")).content
    )] == ["welcome"]
    assert rotate(["alice", "bob"], ["alice", "bob"]) == 200
    assert rotate(["alice", "bob"], ["alice", "bob"]) == 200
    assert [item.kind for item in inbox_adapter.validate_json(
        client.get(inbox, headers=auth("bob")).content
    )] == ["welcome", "rotation"]
    assert client.get(status + "?epoch=1", headers=auth("bob")).json() == {
        "group_id": "demo", "epoch": 1, "active_epoch": 2, "accepted": 7, "limit": 7,
    }
    user, mid, _, _ = winner
    replay = client.put(f"{MESSAGES}/{mid}", headers=auth(user), json=packet(1))
    assert replay.status_code == 200 and replay.json()["transcript_index"] == 7
    stale = client.put(f"{MESSAGES}/{loser[1]}", headers=auth(loser[0]), json=packet(1))
    assert stale.status_code == 409 and stale.headers["X-Archive-Rejection"] == "epoch-closed"


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_rotation_preserves_legacy_over_limit_history(client: TestClient, engine: Engine) -> None:
    setup_group(client)
    with Session(engine) as db, db.begin():
        group = db.get_one(ChatGroup, "demo")
        for index in range(1, 9):
            db.add(Message(group_id="demo", message_id=uuid4(), transcript_index=index,
                           epoch=0, encrypted_sender_data=b"m", ciphertext=b"c"))
        group.next_transcript_index = 9

    headers = auth("alice")
    rejected = client.put(f"{MESSAGES}/{uuid4()}", headers=headers, json=packet())
    assert rejected.headers["X-Archive-Rejection"] == "epoch-full"
    assert client.put(f"{GROUP}/epochs/1", headers=headers, json={
        "member_user_ids": ["alice"],
        "membership": {"leaf_user_ids": ["alice"], "deliveries": [
            {"delivery_id": str(uuid4()), "recipient_user_id": "alice", "kind": "rotation", "payload": "cg=="},
        ]},
    }).status_code == 200
    assert client.get(MESSAGES + "/status?epoch=0", headers=headers).json()["accepted"] == 8
    new = client.put(f"{MESSAGES}/{uuid4()}", headers=headers, json=packet(1))
    assert new.status_code == 200 and new.json()["transcript_index"] == 9
    entries = TypeAdapter(list[TranscriptEntry]).validate_json(client.get(MESSAGES, headers=headers).content)
    assert [entry.transcript_index for entry in entries] == list(range(1, 10))
