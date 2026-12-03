"""Exercise two desktop client backends against the PostgreSQL-backed API."""

from base64 import b64encode
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, closing, contextmanager
from json import loads
from pathlib import Path
from typing import cast

import httpx
import pytest
from fastapi.testclient import TestClient

from Client.backend.client_backend import ClientBackend
from Client.identity.service import IdentityService
from Client.networking.api_client import ApiClient
from Client.storage.state_store import ClientStateStore
from Security.models.group_models.group_state import EPOCH_MESSAGE_LIMIT
from Server.schemas.archived_message_response import ArchivedMessageResponse
from Server.schemas.encrypted_message_upload import EncryptedMessageUpload

from .test_public_registration import client as client, engine as engine


type OpenClient = Callable[[str, int], AbstractContextManager[tuple[ClientBackend, ClientStateStore]]]


@pytest.fixture
def requests_to_server() -> list[httpx.Request]:
    return []


@pytest.fixture
def open_client(client: TestClient, tmp_path: Path, requests_to_server: list[httpx.Request]) -> OpenClient:
    def forward(request: httpx.Request) -> httpx.Response:
        requests_to_server.append(request)
        response = client.request(request.method, request.url.raw_path.decode(),
                                  headers=dict(request.headers), content=request.content)
        return httpx.Response(response.status_code, content=response.content, headers=dict(response.headers))

    @contextmanager
    def open_backend(name: str, port: int) -> Generator[tuple[ClientBackend, ClientStateStore]]:
        with (
            closing(ClientStateStore(tmp_path / name)) as store,
            closing(ApiClient("http://testserver", transport=httpx.MockTransport(forward))) as api,
        ):
            yield ClientBackend(store, IdentityService(), api, f"ws://127.0.0.1:{port}/chat"), store

    return open_backend


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_independent_accounts_exchange_encrypted_messages(
    client: TestClient, open_client: OpenClient, requests_to_server: list[httpx.Request],
) -> None:
    with open_client("alice", 8765) as (alice, alice_store), open_client("bob", 8766) as (bob, bob_store):
        assert alice_store.load_identity() is None
        assert bob_store.load_identity() is None
        founder, guest = alice.register("Alice"), bob.register("Bob")
        assert founder.id != guest.id
        alice_identity, bob_identity = alice_store.load_identity(), bob_store.load_identity()
        assert alice_identity is not None and bob_identity is not None
        assert alice_identity.api_token and bob_identity.api_token
        assert alice_identity.api_token != bob_identity.api_token
        assert alice_identity.signing_private_key != bob_identity.signing_private_key
        assert alice.list_users() == [guest] and bob.list_users() == [founder]

        group = alice.create_group("Integration chat")
        assert alice.list_groups() == [group] and bob.list_groups() == []
        invitation = alice.invite_user(group.id, guest.id)
        assert bob.list_invitations() == [invitation]
        accepted = bob.respond_to_invitation(invitation.invitation_id, "accept")
        assert accepted.status == "accepted" and bob.list_groups() == []
        package = bob_store.load_invitation_package(guest.id, invitation.invitation_id)
        assert package is not None
        alice.complete_join(invitation.invitation_id)
        assert bob.sync_membership().applied == 1
        assert bob.list_groups() == [group]
        assert alice.group_members(group.id) == bob.group_members(group.id) == (founder.id, guest.id)

        first = alice.send_chat(group.id, "Private message from Alice")
        assert first.index == 1 and bob.sync_chat(group.id).received == 1
        reply = bob.send_chat(group.id, "Private reply from Bob")
        assert reply.index == 2 and alice.sync_chat(group.id).received == 1
        assert alice.chat_history(group.id) == bob.chat_history(group.id) == (first, reply)

        transcript_path = f"/api/groups/{group.id}/messages"
        alice_headers = {"Authorization": f"Bearer {alice_identity.api_token}"}
        bob_headers = {"Authorization": f"Bearer {bob_identity.api_token}"}
        uploads = [request for request in requests_to_server
                   if request.method == "PUT" and request.url.path.startswith(transcript_path + "/")]
        assert len(uploads) == 2
        for entry, upload, recipient in zip((first, reply), uploads, (bob_headers, alice_headers), strict=True):
            assert upload.url.path == f"{transcript_path}/{entry.id}"
            assert set(cast(dict[str, object], loads(upload.content))) == {
                "epoch", "encrypted_sender_data", "ciphertext",
            }
            envelope = EncryptedMessageUpload.model_validate_json(upload.content)
            stored = client.get(f"{transcript_path}/{entry.index}", headers=recipient)
            assert stored.status_code == 200
            archived = ArchivedMessageResponse.model_validate_json(stored.content)
            assert (archived.group_id, archived.message_id, archived.transcript_index) == (
                group.id, entry.id, entry.index,
            )
            assert archived.epoch == envelope.epoch == entry.packet.epoch
            assert archived.encrypted_sender_data == envelope.encrypted_sender_data == entry.packet.encrypted_sender_data
            assert archived.ciphertext == envelope.ciphertext == entry.packet.ciphertext
            assert entry.body.encode() not in archived.ciphertext
            assert entry.body.encode() not in archived.encrypted_sender_data

        alice.remove_member(group.id, guest.id)
        assert bob.sync_membership().applied == 1
        assert bob.list_groups() == []
        assert client.get(transcript_path, headers=bob_headers).status_code == 403
        assert client.get(f"{transcript_path}/1", headers=bob_headers).status_code == 403
        assert client.get(f"{transcript_path}/1", headers=alice_headers).status_code == 200

        # Inspect outbound bytes on the test client side. Signing and
        # invitation private keys never become API arguments.
        private_keys = (
            alice_identity.signing_private_key, bob_identity.signing_private_key,
            package.private_package.init_private_key.private_bytes_raw(),
            package.private_package.leaf_private_key.private_bytes_raw(),
        )
        local_only = [first.body.encode(), reply.body.encode()]
        for key in private_keys:
            local_only.extend((key, b64encode(key), key.hex().encode()))
        assert not any(value in request.content for request in requests_to_server for value in local_only)


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_restarted_client_catches_up_across_rotation(open_client: OpenClient) -> None:
    with open_client("Alice", 8765) as (alice, _):
        founder = alice.register("Alice")
        gid = alice.create_group("Project chat").id
        with open_client("Bob", 8766) as (bob, _):
            guest = bob.register("Bob")
            assert bob.list_users() == [founder]
            assert alice.list_users() == [guest]
            invitation = alice.invite_user(gid, guest.id)
            _ = bob.respond_to_invitation(invitation.invitation_id, "accept")
            alice.complete_join(invitation.invitation_id)
            assert bob.sync_membership().applied == 1
            initial_epoch = bob.chat_epoch(gid)
            assert initial_epoch == alice.chat_epoch(gid)

        for index in range(1, EPOCH_MESSAGE_LIMIT + 1):
            assert alice.send_chat(gid, f"Message {index}").index == index
        _ = alice.sync_chat(gid)
        assert alice.chat_epoch(gid) == initial_epoch + 1
        last_index = EPOCH_MESSAGE_LIMIT + 1
        assert alice.send_chat(gid, f"Message {last_index}").index == last_index

        with open_client("Bob", 8766) as (bob, _):
            assert bob.get_registered_profile() == guest
            assert bob.chat_epoch(gid) == initial_epoch
            assert bob.sync_chat(gid).received == last_index
            assert bob.chat_epoch(gid) == initial_epoch + 1
            history = bob.chat_history(gid)
            assert [(row.index, row.sender, row.body) for row in history] == [
                (index, founder.id, f"Message {index}") for index in range(1, last_index + 1)
            ]
            assert bob.sync_chat(gid).received == 0
            assert bob.chat_history(gid) == history
