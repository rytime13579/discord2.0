from base64 import b64encode
from copy import deepcopy
from pathlib import Path
from typing import TypedDict, cast
from uuid import UUID, uuid4

import httpx
from fastapi.testclient import TestClient

from Client.inspection.demo_capture import freeze
from Client.models.accounts.user_profile import UserProfile
from Client.inspection.protocol_events import ProtocolFeed
from Client.tests.test_archive_chat import ChatRelay, joined
from Inspector.backend.capture import DemoCapture, decode_message_key, encode_message_key
from Inspector.backend.contracts import MessageKeyResult
from Inspector.backend.inspection import inspect
from Inspector.backend.service import Inspector, create_app
from Security.models.user import User
from Security.services.message_services.message_service import MessageKey
from Security.tests.test_epoch_rotation import Chat, chat as chat, managed, send, rotate


class Envelope(TypedDict):
    group_id: str
    epoch: int
    ciphertext: str | None
    encrypted_sender_data: bytes
    message_id: UUID
    transcript_index: int


def test_authenticated_independent_attempts(chat: Chat) -> None:
    groups, messages, members, gid = chat
    archive: list[Envelope] = []

    def append(sender: User, body: str) -> None:
        packet = send(messages, members, gid, sender, body)
        archive.append(Envelope(group_id=gid, epoch=packet.epoch, ciphertext=b64encode(packet.ciphertext).decode(),
                            encrypted_sender_data=packet.encrypted_sender_data, message_id=uuid4(),
                            transcript_index=len(archive) + 1))

    for _ in range(7):
        append(members[0], "old")
    _ = rotate(groups, members, gid)
    bob = managed(members[1], gid)
    frozen = freeze(bob, UserProfile("bob", "Bob"), 7)
    append(members[0], "eight")
    append(members[0], "nine")
    append(members[1], "Bob's own send")
    original = deepcopy(archive)
    before = messages.current_receive_chains(bob)
    results = inspect(frozen, archive).rows
    assert [row.result for row in results] == ["Authentication failed"] * 7 + ["Decrypted"] * 3
    assert [row.plaintext for row in results[7:]] == ["eight", "nine", "Bob's own send"]
    for _ in range(2):
        assert inspect(frozen, archive).rows == results
    assert frozen.leaves[0] is not None
    assert archive == original and frozen.leaves[0].next_generation == 0
    after = messages.current_receive_chains(bob)
    assert [vars(r) for r in before] == [vars(r) for r in after]
    ciphertext = archive[7]["ciphertext"]
    assert ciphertext is not None
    bad = archive[7].copy()
    bad["ciphertext"] = b64encode(b"invalid").decode()
    assert inspect(frozen, [bad]).rows[0].result == "Authentication failed"
    missing = archive[7].copy()
    missing["ciphertext"] = None
    assert inspect(frozen, [bad]).rows[0].ciphertext == bad["ciphertext"]
    for entry in (archive[8], missing):
        row, = inspect(frozen, [entry]).rows
        assert row.result == "Could not test" and row.ciphertext == entry["ciphertext"]


def test_archived_message_key_uses_only_the_selected_row_and_epoch(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    feed = ProtocolFeed(capture_ratchet_steps=True)
    with relay.open("alice", protocol_feed=feed) as (alice, _), relay.open("bob", demo_capture=True) as (bob, _):
        for generation in range(7):
            _ = alice.send_chat(gid, f"Message {generation}")
        _ = bob.sync_chat(gid)
        frozen = DemoCapture.model_validate_json(bob.capture_chat(gid)[0])
        assert frozen.metadata.applied_epoch == 1
        assert frozen.leaves[0] is not None and frozen.leaves[0].next_generation == 7
        _ = alice.sync_chat(gid)
        _ = alice.send_chat(gid, "Next epoch")
        _ = bob.sync_chat(gid)
        next_epoch_capture = DemoCapture.model_validate_json(bob.capture_chat(gid)[0])
        assert next_epoch_capture.metadata.applied_epoch == 2
    _, events = feed.after(0, gid)
    assert events is not None
    first = events[0]
    assert first["type"] == "message_sent"
    token = first.get("demo_message_key")
    assert token is not None
    archive = [{**packet, "transcript_index": index, "group_id": gid, "message_id": mid}
               for mid, (index, packet) in relay.archive.items()]

    def read(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Demo-Key"] == "test-only"
        if request.url.path == "/api/groups/":
            return httpx.Response(200, json=[{"group_id": gid, "group_name": "Study",
                                             "active_epoch": 2, "last_transcript_index": 8}])
        assert request.url.path == f"/api/groups/{gid}/messages"
        return httpx.Response(200, json=archive)

    with (
        httpx.Client(base_url="http://archive", headers={"X-Demo-Key": "test-only"},
                     transport=httpx.MockTransport(read)) as upstream,
        TestClient(create_app(Inspector(upstream)), base_url="http://localhost") as client,
    ):
        capture = frozen.model_dump(mode="json")

        def attempt(index: int, key: str, context: object = capture):
            response = client.post("/inspector/attempt-key", json={
                "capture": context, "transcript_index": index, "message_key": key,
            })
            assert response.headers["Cache-Control"] == "no-store"
            assert key not in response.text
            return response

        original = client.post("/inspector/attempt", json=capture)
        assert original.status_code == 200
        rows = cast(list[dict[str, object]], original.json()["rows"])
        assert rows[0]["ciphertext"] == archive[0]["ciphertext"]
        assert rows[0]["plaintext"] is None

        opened = attempt(1, token)
        assert opened.status_code == 200
        assert MessageKeyResult.model_validate_json(opened.content) == MessageKeyResult(
            result="Decrypted", plaintext="Message 0",
        )
        for index, result in ((2, "Authentication failed"), (8, "Missing capture context")):
            response = attempt(index, token)
            assert response.status_code == 200
            assert response.json() == {"result": result, "plaintext": None}
        mismatched = attempt(1, token, next_epoch_capture.model_dump(mode="json"))
        assert mismatched.status_code == 200
        assert mismatched.json() == {"result": "Missing capture context", "plaintext": None}

        material = decode_message_key(token)
        wrong_nonce = bytes([material.nonce[0] ^ 1]) + material.nonce[1:]
        assert attempt(1, encode_message_key(MessageKey(material.key, wrong_nonce))).json() == {
            "result": "Authentication failed", "plaintext": None,
        }
        leaves = list(frozen.leaves)
        assert leaves[0] is not None and leaves[1] is not None
        leaves[0] = leaves[0].model_copy(update={"public_signing_key": leaves[1].public_signing_key})
        wrong_signer = frozen.model_copy(update={"leaves": tuple(leaves)}).model_dump(mode="json")
        assert attempt(1, token, wrong_signer).json() == {"result": "Authentication failed", "plaintext": None}

        invalid = attempt(1, "invalid-token")
        assert invalid.status_code == 422 and "Invalid key format" in invalid.text
        assert attempt(99, token).status_code == 404
        assert client.post("/inspector/attempt", json=capture).content == original.content
