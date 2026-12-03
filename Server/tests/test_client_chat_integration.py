"""Exercise two desktop client backends against the PostgreSQL-backed API."""

from collections.abc import Generator
from contextlib import closing, contextmanager
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from Client.backend.client_backend import ClientBackend
from Client.identity.service import IdentityService
from Client.networking.api_client import ApiClient
from Client.storage.state_store import ClientStateStore
from Security.models.group_models.group_state import EPOCH_MESSAGE_LIMIT

from .test_public_registration import client as client, engine as engine


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_restarted_client_catches_up_across_rotation(client: TestClient, tmp_path: Path) -> None:
    def forward(request: httpx.Request) -> httpx.Response:
        response = client.request(request.method, request.url.raw_path.decode(),
                                  headers=dict(request.headers), content=request.content)
        return httpx.Response(response.status_code, content=response.content, headers=dict(response.headers))

    @contextmanager
    def open_client(name: str, port: int) -> Generator[ClientBackend]:
        with (
            closing(ClientStateStore(tmp_path / name)) as store,
            closing(ApiClient("http://testserver", transport=httpx.MockTransport(forward))) as api,
        ):
            yield ClientBackend(store, IdentityService(), api, f"ws://127.0.0.1:{port}/chat")

    with open_client("Alice", 8765) as alice:
        founder = alice.register("Alice")
        gid = alice.create_group("Project chat").id
        with open_client("Bob", 8766) as bob:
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

        with open_client("Bob", 8766) as bob:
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
