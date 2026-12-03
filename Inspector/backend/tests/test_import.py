from typing import cast
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from Client.inspection.demo_capture import freeze
from Client.models.accounts.user_profile import UserProfile
from Inspector.backend.service import Inspector, create_app
from Inspector.backend.contracts import DemoEnvelope, InspectionResponse
from Security.tests.test_epoch_rotation import Chat, chat as chat, managed, send


def test_import(chat: Chat) -> None:
    _, messages, members, gid = chat
    state = managed(members[1], gid)
    capture = freeze(state, UserProfile("bob", "Bob"), 0)
    packet = send(messages, members, gid, members[0], "after")
    envelope = DemoEnvelope(group_id=gid, epoch=packet.epoch, ciphertext=packet.ciphertext,
                            encrypted_sender_data=packet.encrypted_sender_data,
                            message_id=uuid4(), transcript_index=1)
    def read(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/groups/":
            return httpx.Response(200, json=[dict(group_id=gid, group_name="group",
                                                  active_epoch=state.epoch, last_transcript_index=1)])
        return httpx.Response(200, json=[envelope.model_dump(mode="json")])

    with httpx.Client(base_url="http://archive", transport=httpx.MockTransport(read)) as upstream:
        with TestClient(create_app(Inspector(upstream)), base_url="http://localhost") as client:
            for _ in range(2):
                response = client.post("/inspector/attempt", content=capture.model_dump_json())
                assert InspectionResponse.model_validate_json(response.content).rows[0].plaintext == "after"
            body = capture.model_dump(mode="json")
            for fields in ({"format_version": "2"}, {"sender_data_secret": "!!"},
                           {"epoch_transcript_hash": "YQ=="}, {"leaves": 1}):
                assert client.post("/inspector/attempt", json=body | fields).status_code == 422
            metadata = cast(dict[str, object], body["metadata"])
            assert client.post("/inspector/attempt", json=body | {
                "metadata": metadata | {"group_id": "unknown"}}).status_code == 404
            assert client.post("/inspector/attempt", content=b"x" * 1048577).status_code == 413
