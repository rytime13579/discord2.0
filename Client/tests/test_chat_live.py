from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from queue import Empty
from threading import Event
from time import monotonic
from typing import override

import httpx
import pytest
from websockets.sync.client import connect

from Client.ui.chat_controls import ChatRequest, ChatResult
from Client.networking.chat_live import MAX_FRAME, SyncHints, listen, notify_peer
from Client.backend.client_backend import ClientBackend
from Client.ui.signup_frontend import SignupWorker

from Client.tests.test_archive_chat import ChatRelay, joined


def test_notifications_are_bounded_and_coalesced() -> None:
    hints = SyncHints()
    hints.set_active(["alpha", "beta"])
    for frame in (b"sync:alpha", "sync:unknown", "sync:", "sync:alpha\n", "sync:" + "x" * MAX_FRAME):
        assert not hints.offer(frame)
    assert hints.offer("sync:alpha")
    assert not hints.offer("sync:alpha")
    assert hints.offer("sync:beta")
    hints.set_active(["alpha"])
    assert hints.drain() == {"alpha"}
    assert hints.drain() == set()


def test_loopback_listener_accepts_one_hint_and_checks_path() -> None:
    hints = SyncHints()
    hints.set_active(["room"])
    with listen(hints, "127.0.0.1", 0, "/inbox") as port:
        with connect(f"ws://127.0.0.1:{port}/inbox", proxy=None) as socket:
            socket.send("sync:" + "x" * MAX_FRAME)
        with connect(f"ws://127.0.0.1:{port}/wrong", proxy=None) as socket:
            _ = socket
        assert not hints.drain()
        notify_peer(f"ws://127.0.0.1:{port}/inbox", "room")
        assert hints.drain() == {"room"}


@contextmanager
def running(relay: ChatRelay, user: str, hints: SyncHints) -> Generator[SignupWorker, None, None]:
    @contextmanager
    def open_client() -> Generator[ClientBackend, None, None]:
        with relay.open(user) as (backend, _):
            yield backend

    worker = SignupWorker(open_client, hints)
    try:
        yield worker
    finally:
        worker.close()
        worker.join()


def wait_for_chat(worker: SignupWorker, action: str, count: int) -> ChatResult:
    deadline = monotonic() + 4
    while monotonic() < deadline:
        try:
            result = worker.results.get(timeout=0.2)
        except Empty:
            continue
        if isinstance(result, ChatResult) and result.request.action == action and len(result.history or ()) == count:
            return result
    pytest.fail(f"Missing {action} chat result with {count} entries")


def test_worker_live_and_reopen_catch_up_across_rotation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    bob_hints = SyncHints()
    with listen(bob_hints, "127.0.0.1", 0, "/inbox") as port:
        def wake_bob(url: str, group_id: str) -> None:
            assert url == "ws://example.test"
            assert relay.archive  # Publication must already have a receipt.
            notify_peer(f"ws://127.0.0.1:{port}/inbox", group_id)

        monkeypatch.setattr("Client.ui.signup_frontend.notify_peer", wake_bob)
        with running(relay, "bob", bob_hints) as bob, running(relay, "alice", SyncHints()) as alice:
            _ = wait_for_chat(bob, "live", 0)
            _ = wait_for_chat(alice, "live", 0)
            alice.request_chat(ChatRequest(gid, "send", "first"))
            assert wait_for_chat(alice, "send", 1).status == "Sent."
            first = wait_for_chat(bob, "live", 1)
            assert first.history is not None and first.history[0].body == "first"

    def unavailable(_url: str, _group_id: str) -> None:
        raise OSError("Peer offline")

    monkeypatch.setattr("Client.ui.signup_frontend.notify_peer", unavailable)
    with running(relay, "alice", SyncHints()) as alice:
        _ = wait_for_chat(alice, "live", 1)
        for count in range(2, 8):
            alice.request_chat(ChatRequest(gid, "send", f"message {count}"))
            assert wait_for_chat(alice, "send", count).status.startswith("Sent.")
        alice.request_chat(ChatRequest(gid, "send", "message 8"))
        result = wait_for_chat(alice, "send", 8)
        assert result.status.startswith("Sent.")
        expected = result.history

    with running(relay, "bob", SyncHints()) as bob:
        caught_up = wait_for_chat(bob, "live", 8)
        assert caught_up.history == expected
        assert caught_up.history is not None
        assert [entry.index for entry in caught_up.history] == list(range(1, 9))
        assert [entry.packet.epoch for entry in caught_up.history] == [1] * 7 + [2]
        bob.request_chat(ChatRequest(gid, "sync"))
        assert wait_for_chat(bob, "sync", 8).history == expected



class InterruptibleArchive(ChatRelay):
    def __init__(self, directory: Path) -> None:
        super().__init__(directory)
        self.disconnect_bob: Event = Event()

    @override
    def handle(self, request: httpx.Request) -> httpx.Response:
        if (self.disconnect_bob.is_set() and request.headers.get("Authorization") == "Bearer bob"
                and "/messages" in request.url.path):
            raise httpx.ConnectError("Simulated outage", request=request)
        return super().handle(request)


def test_running_worker_recovers_connectivity_without_a_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("Client.ui.signup_frontend._RECONCILE_SECONDS", 0.1)
    relay = InterruptibleArchive(tmp_path)
    gid = joined(relay, "bob")
    relay.disconnect_bob.set()
    with running(relay, "bob", SyncHints()) as bob:
        assert wait_for_chat(bob, "live", 0).status.startswith("Server unavailable.")
        with relay.open("alice") as (alice, _):
            _ = alice.send_chat(gid, "missed during outage")
        relay.disconnect_bob.clear()
        caught_up = wait_for_chat(bob, "live", 1)
        assert caught_up.history is not None
        assert caught_up.history[0].body == "missed during outage"
