from collections.abc import Callable, Generator
from contextlib import AbstractContextManager
from pathlib import Path
from Inspector.backend.contracts import InspectionResponse, MessageKeyResult
"""Rehearse against both real FastAPI apps with fresh client stores and a disposable archive."""
from typing import cast
import os
import tkinter as tk
from contextlib import ExitStack, closing, contextmanager
from time import monotonic, sleep
from secrets import token_urlsafe

import httpx
import pytest
from fastapi.testclient import TestClient

from Client.networking.api_client import ApiClient
from Client.backend.client_backend import ClientBackend
from Client.identity.service import IdentityService
from Client.inspection.protocol_events import ProtocolFeed
from Client.ui.signup_frontend import SignupFrontend, SignupWorker
from Client.storage.state_store import ClientStateStore
from Inspector.backend.capture import DemoCapture
from Inspector.backend.service import Inspector, create_app
from Server.tests.test_public_registration import client as client, engine as engine


def capture_with_button(group_id: str, open_backend: Callable[[], AbstractContextManager[ClientBackend]]) -> str:
    root = tk.Tk()
    root.withdraw()
    worker = SignupWorker(open_backend)
    view = SignupFrontend(root, worker, demo=True)

    def wait_for(predicate: Callable[[], bool]) -> None:
        deadline = monotonic() + 5
        while not predicate():
            if monotonic() > deadline:
                pytest.fail("Timed out waiting for Tkinter capture.")
            root.update()
            sleep(0.01)

    try:
        wait_for(lambda: group_id in view._chat_group_ids)  # pyright: ignore[reportPrivateUsage] -- exercise the Tk capture controls
        view._controller.select_group(group_id)  # pyright: ignore[reportPrivateUsage] -- exercise the Tk capture controls
        root.clipboard_clear()
        root.clipboard_append("waiting")
        view._chat_buttons["capture"].invoke()  # pyright: ignore[reportPrivateUsage] -- exercise the Tk capture controls
        wait_for(lambda: root.clipboard_get() != "waiting")
        return root.clipboard_get()
    finally:
        view.close()
        worker.join()


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_live_rehearsal(client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = token_urlsafe()
    monkeypatch.setenv("ENABLE_DEMO", "TRUE")
    monkeypatch.setenv("DEMO_KEY", key)
    demo_reads: list[tuple[str, str]] = []

    def forward(request: httpx.Request) -> httpx.Response:
        if request.headers.get("X-Demo-Key"):
            demo_reads.append((request.method, request.url.path))
        response = client.request(request.method, request.url.raw_path.decode(),
                                  headers=dict(request.headers), content=request.content)
        return httpx.Response(response.status_code, content=response.content, headers=dict(response.headers))

    with ExitStack() as stack:
        transport = httpx.MockTransport(forward)
        upstream = stack.enter_context(httpx.Client(base_url="http://demo", transport=transport,
                                                    headers={"X-Demo-Key": key}))
        inspector = Inspector(upstream)
        browser = stack.enter_context(TestClient(create_app(inspector), base_url="http://localhost"))
        feed = ProtocolFeed(capture_ratchet_steps=True)
        clients: list[ClientBackend] = []
        stores: list[ClientStateStore] = []
        for name in ("Alice", "Bob"):
            store = stack.enter_context(closing(ClientStateStore(tmp_path / name)))
            api = stack.enter_context(closing(ApiClient("http://demo", transport=transport)))
            backend = ClientBackend(store, IdentityService(), api, f"ws://{name.lower()}:8765",
                                    demo_capture=True, protocol_feed=feed if name == "Alice" else None)
            _ = backend.register(name)
            clients.append(backend)
            stores.append(store)
        alice, bob = clients
        gid = alice.create_group("Rehearsal").id
        profile = bob.get_registered_profile()
        assert profile is not None
        invite = alice.invite_user(gid, profile.id)
        _ = bob.respond_to_invitation(invite.invitation_id, "accept")
        _ = alice.complete_join(invite.invitation_id)
        _ = bob.sync_membership()
        for number in range(1, 8):
            assert alice.send_chat(gid, str(number)).index == number
        _ = alice.sync_chat(gid)
        assert alice.chat_epoch(gid) > bob.chat_epoch(gid)
        _ = bob.sync_chat(gid)
        assert alice.chat_epoch(gid) == bob.chat_epoch(gid)
        if os.getenv("RUN_INSPECTOR_TK") == "1":
            @contextmanager
            def worker_backend() -> Generator[ClientBackend]:
                with closing(ClientStateStore(tmp_path / "Bob")) as store, closing(ApiClient(
                    "http://demo", transport=transport
                )) as api:
                    yield ClientBackend(store, IdentityService(), api, "ws://bob:8765", demo_capture=True)

            body = capture_with_button(gid, worker_backend)
        else:
            body, _ = bob.capture_chat(gid)
        for number in (8, 9):
            _ = alice.send_chat(gid, str(number))
        _ = bob.sync_chat(gid)
        epoch = bob.chat_epoch(gid)
        saved = [s.chat_snapshot(gid, epoch) for s in stores]
        assert all(saved)
        archive_url = f"/api/groups/{gid}/messages"
        archive = cast(list[dict[str, object]], upstream.get(archive_url).json())
        response = browser.post("/inspector/attempt", content=body)
        assert response.status_code == 200
        data = InspectionResponse.model_validate_json(response.content)
        assert data.capture.last_transcript_index == 7 and data.capture.applied_epoch == epoch
        assert [r.result for r in data.rows] == ["Authentication failed"] * 7 + ["Decrypted"] * 2
        assert [r.plaintext for r in data.rows] == [None] * 7 + ["8", "9"]
        assert [r.ciphertext for r in data.rows[:7]] == [row["ciphertext"] for row in archive[:7]]
        assert [r.relation for r in data.rows] == ["Before T"] * 7 + ["After T"] * 2
        for _ in range(2):
            assert InspectionResponse.model_validate_json(browser.post("/inspector/attempt", content=body).content).rows == data.rows
        consumed, _ = bob.capture_chat(gid)
        _, events = feed.after(0, gid)
        assert events is not None
        token = next(event.get("demo_message_key") for event in events
                     if event["type"] == "message_sent" and event["transcript_index"] == 8)
        assert token is not None
        consumed_report = InspectionResponse.model_validate_json(browser.post("/inspector/attempt", content=consumed).content)
        assert consumed_report.rows[7].ciphertext == archive[7]["ciphertext"]
        context = DemoCapture.model_validate_json(consumed).model_dump(mode="json")
        for index, expected in (
            (8, MessageKeyResult(result="Decrypted", plaintext="8")),
            (9, MessageKeyResult(result="Authentication failed")),
            (7, MessageKeyResult(result="Missing capture context")),
        ):
            checked = browser.post("/inspector/attempt-key", json={
                "capture": context, "transcript_index": index, "message_key": token,
            })
            assert checked.status_code == 200
            assert MessageKeyResult.model_validate_json(checked.content) == expected
        assert saved == [s.chat_snapshot(gid, epoch) for s in stores]
        assert upstream.get(archive_url).json() == archive
        assert set(demo_reads) == {("GET", "/api/groups/"), ("GET", f"/api/groups/{gid}/messages")}
