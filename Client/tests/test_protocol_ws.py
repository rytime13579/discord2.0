"""Exercise protocol observation with real worker-owned client databases."""

import sqlite3
from collections.abc import Generator
from concurrent.futures import Future
from contextlib import ExitStack, closing, contextmanager
from hashlib import sha256
from json import dumps, loads
from pathlib import Path
from socket import socket
from threading import Event, get_ident
from typing import cast
from uuid import UUID

import httpx
import pytest
from websockets.exceptions import ConnectionClosedOK
from websockets.sync.client import ClientConnection, connect
from websockets.sync.connection import Connection

from Client.backend.client_backend import ClientBackend
from Client.inspection.protocol_events import SnapshotStart
from Client.inspection.protocol_registration import ProtocolRegistration
from Client.inspection.protocol_snapshot import ProtocolSnapshot
from Client.inspection.protocol_ws import ProtocolWsSettings, listen_protocol
from Client.ui.signup_frontend import SignupWorker
from Client.tests.test_archive_chat import ChatRelay, joined


def test_protocol_listener_is_disabled_without_settings() -> None:
    def unexpected_read(group_id: str) -> Future[SnapshotStart | None]:
        raise AssertionError(group_id)

    with listen_protocol(None, unexpected_read) as port:
        assert port is None


def test_enabled_protocol_bind_settings() -> None:
    assert ProtocolWsSettings.from_env({}) == ProtocolWsSettings("127.0.0.1", 8767)
    assert ProtocolWsSettings.from_env({
        "DEMO_PROTOCOL_WS_BIND_HOST": "::1", "DEMO_PROTOCOL_WS_BIND_PORT": "9001",
    }) == ProtocolWsSettings("::1", 9001)
    for port in ("x", "0", "65536"):
        with pytest.raises(ValueError, match="DEMO_PROTOCOL_WS_BIND_PORT"):
            _ = ProtocolWsSettings.from_env({"DEMO_PROTOCOL_WS_BIND_PORT": port})


@contextmanager
def _observe(relay: ChatRelay, user: str) -> Generator[int, None, None]:
    @contextmanager
    def open_client() -> Generator[ClientBackend, None, None]:
        with relay.open(user) as (backend, _):
            yield backend

    worker = SignupWorker(open_client)
    try:
        with listen_protocol(ProtocolWsSettings(port=0), worker.request_protocol_snapshot) as port:
            assert port is not None
            yield port
    finally:
        worker.close()
        worker.join()


def _connect(port: int) -> ClientConnection:
    return connect(f"ws://127.0.0.1:{port}/", open_timeout=2, close_timeout=1, proxy=None)


def _request(socket: Connection, value: str | bytes) -> tuple[str, dict[str, object]]:
    socket.send(value)
    frame = socket.recv(timeout=4)
    assert isinstance(frame, str)
    return frame, cast(dict[str, object], loads(frame))


def _subscribe(group_id: str) -> str:
    return dumps({"version": 1, "type": "subscribe", "group_id": group_id})


def test_two_clients_report_local_state_and_refresh_on_reconnect(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    group_id = joined(relay, "bob", "charlie")
    with relay.open("alice") as (alice, _):
        alice.remove_member(group_id, "charlie")
        state = alice.restore_group_state(group_id)
        tree = state.ratchet_tree
        fingerprint = sha256(tree.get_leaf(0).public_key).hexdigest()
        private_ids = set(state.private_tree_keys_snapshot())
    with relay.open("bob") as (bob, _):
        assert bob.sync_membership().applied == 1

    subscribe = _subscribe(group_id)
    with _observe(relay, "alice") as alice_port, _observe(relay, "bob") as bob_port:
        assert alice_port != bob_port
        with _connect(alice_port) as observer, _connect(bob_port) as peer:
            _, first = _request(observer, subscribe)
            _, second_client = _request(peer, subscribe)
            assert set(first) == {"version", "stream_id", "sequence", "type", "snapshot"}
            assert first["version"] == first["sequence"] == second_client["sequence"] == 1
            assert first["type"] == second_client["type"] == "snapshot"
            stream_id = cast(str, first["stream_id"])
            assert UUID(stream_id).version == 4
            assert second_client["stream_id"] != stream_id

            snapshot = cast(ProtocolSnapshot, first["snapshot"])
            bob_snapshot = cast(ProtocolSnapshot, second_client["snapshot"])
            assert snapshot["client"] == {"id": "alice", "display_name": "Alice"}
            assert bob_snapshot["client"] == {"id": "bob", "display_name": "Bob"}
            assert snapshot["group"] == bob_snapshot["group"] == {"id": group_id, "display_name": "Study"}
            assert snapshot["epoch"] == bob_snapshot["epoch"] == 3
            assert {node["id"] for node in snapshot["nodes"] if node["has_private_key"]} == private_ids
            assert not bob_snapshot["nodes"][0]["has_private_key"]
            assert snapshot["nodes"][0]["public_key_fingerprint"] == fingerprint
            assert snapshot["nodes"][0]["next_generation"] == 0
            assert snapshot["nodes"][2]["member_id"] == "bob"
            assert snapshot["nodes"][2]["next_generation"] == 0

            nodes = {node["id"]: node for node in snapshot["nodes"]}
            assert set(nodes) == {0, 1, 2, 3, 4}
            assert snapshot["root_id"] == 3
            assert [(node["parent_id"], node["left_id"], node["right_id"]) for node in nodes.values()] == [
                (1, None, None), (3, 0, 2), (1, None, None), (None, 1, 4), (3, None, None),
            ]
            assert nodes[4] == {
                "id": 4, "parent_id": 3, "left_id": None, "right_id": None, "leaf_index": 2,
                "occupied": False, "member_id": None, "public_key_fingerprint": None,
                "has_private_key": False, "next_generation": None,
            }

            with relay.open("alice") as (alice, _):
                _ = alice.send_chat(group_id, "first message")
            _, refreshed = _request(observer, subscribe)
            assert refreshed["stream_id"] == stream_id
            assert refreshed["sequence"] == 2
            assert cast(ProtocolSnapshot, refreshed["snapshot"])["nodes"][0]["next_generation"] == 1

        with relay.open("alice") as (alice, _):
            _ = alice.send_chat(group_id, "second message")
        with _connect(alice_port) as reconnected:
            _, fresh = _request(reconnected, subscribe)
            assert fresh["stream_id"] != stream_id
            assert fresh["sequence"] == 1
            assert cast(ProtocolSnapshot, fresh["snapshot"])["nodes"][0]["next_generation"] == 2


def _database_dump(path: Path) -> tuple[str, ...]:
    with closing(sqlite3.connect(path)) as connection:
        return tuple(connection.iterdump())


def test_rejected_requests_preserve_state_and_frames_exclude_secrets(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    group_id = joined(relay)
    plaintext = "observer must never see this message"
    with relay.open("alice") as (alice, _):
        _ = alice.send_chat(group_id, plaintext)
    db = tmp_path / "alice" / "client.sqlite"
    before = _database_dump(db)

    with _observe(relay, "alice") as port, _connect(port) as observer:
        for sequence, (request, code) in enumerate([
            (b"{}", "invalid_request"),
            ("{", "invalid_request"),
            ("[]", "invalid_request"),
            ('{"version":true,"type":"subscribe","group_id":"x"}', "invalid_request"),
            ('{"version":1,"version":1,"type":"subscribe","group_id":"x"}', "invalid_request"),
            ('{"version":2,"type":"subscribe","group_id":"x"}', "unsupported_version"),
            (dumps({"version": 1, "type": "send", "group_id": group_id, "body": plaintext}), "unsupported_request"),
            (dumps({"version": 1, "type": "subscribe", "group_id": group_id, "body": plaintext}), "invalid_request"),
            (_subscribe("missing"), "unknown_group"),
        ], start=1):
            raw, error = _request(observer, request)
            assert set(error) == {"version", "stream_id", "sequence", "type", "code", "message"}
            assert error["version"] == 1 and error["sequence"] == sequence
            assert error["type"] == "error" and error["code"] == code
            assert plaintext not in raw

        raw, response = _request(observer, _subscribe(group_id))
        assert set(response) == {"version", "stream_id", "sequence", "type", "snapshot"}
        snapshot = cast(ProtocolSnapshot, response["snapshot"])
        assert set(snapshot) == {"client", "group", "epoch", "root_id", "nodes"}
        assert set(snapshot["client"]) == set(snapshot["group"]) == {"id", "display_name"}
        assert set(snapshot["nodes"][0]) == {
            "id", "parent_id", "left_id", "right_id", "leaf_index", "occupied",
            "member_id", "public_key_fingerprint", "has_private_key", "next_generation",
        }
        assert snapshot["nodes"][0]["next_generation"] == 1
        assert plaintext not in raw
    assert _database_dump(db) == before
    assert len(relay.archive) == 1


def test_shutdown_closes_observers_and_releases_port(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    group_id = joined(relay)
    with ExitStack() as sockets:
        with _observe(relay, "alice") as port:
            observer = sockets.enter_context(_connect(port))
            assert _request(observer, _subscribe(group_id))[1]["type"] == "snapshot"
        with pytest.raises(ConnectionClosedOK):
            _ = observer.recv(timeout=2)
    with pytest.raises(OSError):
        _ = _connect(port)


def test_registration_starts_after_bind_and_renews_after_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    with socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        endpoint = cast(tuple[str, int], reserve.getsockname())
    port = endpoint[1]
    main_thread = get_ident()
    requests: list[tuple[dict[str, str], str, int, str]] = []
    renewed = Event()

    def post(_client: httpx.Client, url: str, *, headers: dict[str, str], json: dict[str, str]) -> httpx.Response:
        assert url == "http://inspector-backend/register"
        if renewed.is_set():
            return httpx.Response(204)
        with _connect(port) as observer:
            _, frame = _request(observer, _subscribe("study"))
        requests.append((json, headers["X-Demo-Registration-Key"], get_ident(), cast(str, frame["code"])))
        if len(requests) == 1:
            raise httpx.ConnectError("Inspector unavailable")
        renewed.set()
        return httpx.Response(204)

    def snapshot(_group_id: str) -> Future[SnapshotStart | None]:
        result: Future[SnapshotStart | None] = Future()
        result.set_result(None)
        return result

    monkeypatch.setattr(httpx.Client, "post", post)
    registration = ProtocolRegistration("http://inspector-backend/register", "alice", "Alice", "fixture-key", 0.01)
    with listen_protocol(None, snapshot, registration=registration) as disabled:
        assert disabled is None
    assert not requests
    with listen_protocol(ProtocolWsSettings(port=port), snapshot, registration=registration):
        assert renewed.wait(3)
    assert len(requests) >= 2
    for payload, key, thread, code in requests[:2]:
        assert payload == {"alias": "alice", "display_name": "Alice"}
        assert key == "fixture-key"
        assert code == "unknown_group"
        assert thread != main_thread


def test_chat_send_and_receive_while_inspector_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    relay = ChatRelay(tmp_path)
    group_id = joined(relay, "bob")
    started = Event()
    release = Event()
    def post(_client: httpx.Client, url: str, **_kwargs: object) -> httpx.Response:
        assert url == "http://inspector-backend/register"
        started.set()
        _ = release.wait(3)
        raise httpx.ConnectError("Inspector unavailable")

    def snapshot(group_id: str) -> Future[SnapshotStart | None]:
        raise AssertionError(group_id)

    monkeypatch.setattr(httpx.Client, "post", post)
    registration = ProtocolRegistration("http://inspector-backend/register", "alice", "Alice", "fixture-key")
    try:
        with listen_protocol(ProtocolWsSettings(port=0), snapshot, registration=registration):
            assert started.wait(2)
            with relay.open("alice") as (alice, _):
                _ = alice.send_chat(group_id, "Chat continues during the outage")
            with relay.open("bob") as (bob, _):
                assert bob.sync_chat(group_id).received == 1
                assert [message.body for message in bob.chat_history(group_id)] == ["Chat continues during the outage"]
            assert not release.is_set()
    finally:
        release.set()
