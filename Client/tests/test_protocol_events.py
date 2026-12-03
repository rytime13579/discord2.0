"""Observe durable chat and membership operations through actual WebSockets."""

from base64 import b64encode
from collections.abc import Generator
from concurrent.futures import Future
from contextlib import contextmanager
from json import dumps, loads
from pathlib import Path
from queue import Queue
from struct import pack
from typing import cast

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from websockets.sync.connection import Connection

from Client.networking.api_client import ApiClient, ApiTransportError
from Client.ui.chat_controls import ChatRequest, ChatResult
from Client.backend.client_backend import ClientBackend
from Client.inspection.protocol_events import ChainValue, DerivationTrace, MessageEvent, ProtocolFeed, SnapshotStart
from Client.inspection.protocol_snapshot import EpochTrace, ProtocolSnapshot
from Client.inspection.protocol_ws import ProtocolWsSettings, listen_protocol
from Client.ui.signup_frontend import MembershipRequest, SignupWorker
from Client.tests.test_archive_chat import ChatRelay, joined
from Client.tests.test_chat_live import wait_for_chat
from Client.tests.test_membership import _accept  # pyright: ignore[reportPrivateUsage]
from Client.tests.test_protocol_ws import _connect, _database_dump, _request, _subscribe  # pyright: ignore[reportPrivateUsage]
from Inspector.backend.capture import DemoCapture, decode_message_key
from Security.models.group_models.group_state import EpochSecrets
from Security.services.group_services.group_service_helpers.epoch_key_schedule import EpochKeySchedule
from Security.services.message_services.message_service import MessageService, RatchetStep


@contextmanager
def _worker(relay: ChatRelay, user: str, feed: ProtocolFeed | None) -> Generator[SignupWorker, None, None]:
    @contextmanager
    def open_backend() -> Generator[ClientBackend, None, None]:
        with relay.open(user, protocol_feed=feed) as (backend, _):
            yield backend

    worker = SignupWorker(open_backend, protocol_feed=feed)
    try:
        yield worker
    finally:
        worker.close()
        worker.join()


@contextmanager
def _observer(worker: SignupWorker, feed: ProtocolFeed) -> Generator[Connection, None, None]:
    with listen_protocol(ProtocolWsSettings(port=0), worker.request_protocol_snapshot, feed) as port:
        assert port is not None
        with _connect(port) as socket:
            yield socket


def _receive(socket: Connection) -> tuple[str, dict[str, object]]:
    text = socket.recv(timeout=3)
    assert isinstance(text, str)
    return text, cast(dict[str, object], loads(text))


def _chat(worker: SignupWorker, request: ChatRequest, count: int) -> ChatResult:
    worker.request_chat(request)
    return wait_for_chat(worker, request.action, count)


def _snapshot(socket: Connection, group_id: str) -> dict[str, object]:
    _, frame = _request(socket, _subscribe(group_id))
    assert frame["type"] == "snapshot"
    return frame


def _no_event(socket: Connection) -> None:
    with pytest.raises(TimeoutError):
        _ = socket.recv(timeout=0.15)


def _epoch_trace(frame: dict[str, object], group: str, client: str, epoch: int) -> EpochTrace:
    snapshot = cast(ProtocolSnapshot, frame["snapshot"])
    assert (snapshot["group"]["id"], snapshot["client"]["id"], snapshot["epoch"]) == (group, client, epoch)
    assert "epoch_trace" in snapshot
    return snapshot["epoch_trace"]


def test_founder_welcome_and_commit_capture_exact_epoch_seeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    derive = EpochKeySchedule.derive_epoch_secrets
    observed_seeds: list[bytes] = []

    def record_seed(seed: bytes) -> EpochSecrets:
        observed_seeds.append(seed)
        return derive(seed)

    def registration_timeout(*_args: object) -> None:
        raise ApiTransportError(timed_out=True)

    monkeypatch.setattr(EpochKeySchedule, "derive_epoch_secrets", staticmethod(record_seed))
    relay = ChatRelay(tmp_path)
    alice_feed, bob_feed, charlie_feed = (ProtocolFeed(capture_ratchet_steps=True) for _ in range(3))
    with relay.open("alice", protocol_feed=alice_feed) as (alice, _):
        with monkeypatch.context() as during_registration:
            during_registration.setattr(ApiClient, "register_group", registration_timeout)
            with pytest.raises(ApiTransportError):
                _ = alice.create_group("Study")
        pending, = alice.list_pending_groups()
        gid = pending.id
        assert alice_feed.after(0, gid) == (0, [])
        assert alice.retry_group_creation(gid) == pending
        with _worker(relay, "alice", alice_feed) as worker, _observer(worker, alice_feed) as socket:
            founder = _epoch_trace(_snapshot(socket, gid), gid, "alice", 0)
        genesis = alice.restore_group_state(gid).epoch_secrets
        assert genesis is not None
        assert founder["encryption_secret"] == genesis.encryption_secret.hex()
        assert founder["root_path_secret"] is None
        assert founder.get("epoch_seed") == observed_seeds[-1].hex()
        assert founder["sender_chains"] == [{"sender_leaf": 0, "generation": 0, "value": None, "group_context": None}]

        alice.complete_join(_accept(relay, gid, "bob"))
        with relay.open("bob", demo_capture=True, protocol_feed=bob_feed) as (bob, _):
            assert bob.sync_membership().applied == 1
            with _worker(relay, "bob", bob_feed) as worker, _observer(worker, bob_feed) as socket:
                welcome = _epoch_trace(_snapshot(socket, gid), gid, "bob", 1)
                assert welcome["root_path_secret"] is None
                assert welcome.get("epoch_seed") == observed_seeds[-1].hex()

                alice.complete_join(_accept(relay, gid, "charlie"))
                committer_seed = observed_seeds[-1]
                worker.change_membership(MembershipRequest("sync", gid))
                _, event = _receive(socket)
                assert (event["type"], event["client_id"], event["group_id"], event["epoch"]) == (
                    "epoch_applied", "bob", gid, 2,
                )
                applied = _epoch_trace(event, gid, "bob", 2)
                receiver_seed = observed_seeds[-1]
                assert receiver_seed == committer_seed
                assert applied.get("epoch_seed") == receiver_seed.hex()
                retained = _epoch_trace(_snapshot(socket, gid), gid, "bob", 2)
                assert retained == applied

                _, history = bob_feed.after(0, gid)
                assert history is not None
                latest = next(entry for entry in reversed(history)
                              if entry["type"] == "epoch_applied" and entry["epoch"] == 2)
                snapshot = latest["snapshot"]
                assert snapshot is not None and "epoch_trace" in snapshot
                missing_seed = snapshot["epoch_trace"].copy()
                _ = missing_seed.pop("epoch_seed")
                bob_feed.publish({**latest, "snapshot": {**snapshot, "epoch_trace": missing_seed}})
                bob_feed.publish({**latest, "snapshot": {**snapshot, "epoch_trace": {**missing_seed, "epoch_seed": None}}})
                with _observer(worker, bob_feed) as fresh:
                    merged = _epoch_trace(_snapshot(fresh, gid), gid, "bob", 2)
                    assert merged == applied
            with _worker(relay, "alice", alice_feed) as worker, _observer(worker, alice_feed) as socket:
                committer = _epoch_trace(_snapshot(socket, gid), gid, "alice", 2)
            assert committer == applied
            secret = committer["root_path_secret"]
            assert secret is not None
            state = bob.restore_group_state(gid)
            root = state.ratchet_tree.root
            assert root is not None and state.epoch_secrets is not None
            root_key = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"6200 tree update v1/node").derive(
                bytes.fromhex(secret),
            )
            assert X25519PrivateKey.from_private_bytes(root_key).public_key().public_bytes_raw() == root.public_key
            assert applied["encryption_secret"] == state.epoch_secrets.encryption_secret.hex()
            assert all(chain["value"] is None for chain in applied["sender_chains"])
            capture_json, _ = bob.capture_chat(gid)
            _ = DemoCapture.model_validate_json(capture_json)
            stored = "\n".join(_database_dump(tmp_path / "bob" / "client.sqlite"))
            for serialized in (capture_json, stored):
                assert "epoch_seed" not in serialized
                assert receiver_seed.hex() not in serialized and b64encode(receiver_seed).decode() not in serialized

        with relay.open("charlie", protocol_feed=charlie_feed) as (charlie, _):
            assert charlie.sync_membership().applied == 1
        with _worker(relay, "charlie", charlie_feed) as worker, _observer(worker, charlie_feed) as socket:
            joined_trace = _epoch_trace(_snapshot(socket, gid), gid, "charlie", 2)
            assert joined_trace["root_path_secret"] is None
            assert joined_trace["encryption_secret"] == committer["encryption_secret"]
            assert joined_trace.get("epoch_seed") == observed_seeds[-1].hex() == committer_seed.hex()


def test_epoch_seed_absent_from_frames_with_trace_capture_disabled(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    feed = ProtocolFeed()
    with relay.open("alice", protocol_feed=feed) as (alice, _):
        gid = alice.create_group("Study").id
        with _worker(relay, "alice", feed) as worker, _observer(worker, feed) as socket:
            assert "epoch_seed" not in dumps(_snapshot(socket, gid))
            alice.complete_join(_accept(relay, gid, "bob"))
            raw, frame = _receive(socket)
            assert frame["type"] == "epoch_applied" and frame["epoch"] == 1
            assert "epoch_seed" not in raw


@pytest.mark.parametrize("restart", [False, True])
def test_staged_commit_retains_root_and_seed_only_in_process(tmp_path: Path, restart: bool) -> None:
    relay = ChatRelay(tmp_path)
    feed = ProtocolFeed(capture_ratchet_steps=True)
    with relay.open("alice", protocol_feed=feed) as (alice, _):
        gid = alice.create_group("Study").id
        invitation = _accept(relay, gid, "bob")
        relay.fail_publication = True
        with pytest.raises(ApiTransportError):
            alice.complete_join(invitation)
        assert alice.chat_epoch(gid) == 0
        _, events = feed.after(0, gid)
        assert events is not None and all(event["epoch"] == 0 for event in events)
        relay.fail_publication = False
        if not restart:
            alice.complete_join(invitation)
            assert alice.chat_epoch(gid) == 1

    if restart:
        feed = ProtocolFeed(capture_ratchet_steps=True)
        with relay.open("alice", protocol_feed=feed) as (alice, _):
            alice.complete_join(invitation)
            assert alice.chat_epoch(gid) == 1

    with _worker(relay, "alice", feed) as worker, _observer(worker, feed) as socket:
        trace = _epoch_trace(_snapshot(socket, gid), gid, "alice", 1)
        assert trace["encryption_secret"] is not None
        assert (trace["root_path_secret"] is None) == restart
        assert ("epoch_seed" not in trace) == restart


@pytest.mark.parametrize("capture_steps", [False, True])
def test_correlated_success_trace_failed_receive_and_replay(tmp_path: Path, capture_steps: bool) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    body = "Private observer test payload"
    bob_db = tmp_path / "bob" / "client.sqlite"
    alice_feed = ProtocolFeed(capture_ratchet_steps=capture_steps)
    bob_feed = ProtocolFeed(capture_ratchet_steps=capture_steps)
    with (
        _worker(relay, "alice", alice_feed) as alice, _worker(relay, "bob", bob_feed) as bob,
        _observer(alice, alice_feed) as sender, _observer(bob, bob_feed) as receiver,
    ):
        sender_start, receiver_start = _snapshot(sender, gid), _snapshot(receiver, gid)
        assert sender_start["stream_id"] != receiver_start["stream_id"]

        relay.lose_response = True
        pending = _chat(alice, ChatRequest(gid, "send", body), 1).history
        assert pending is not None and pending[0].index is None
        _no_event(sender)
        mid = pending[0].id
        retry = ChatRequest(gid, "retry", message_id=mid)
        _ = _chat(alice, retry, 1)
        sent_text, sent = _receive(sender)
        assert sent["type"] == "message_sent"
        assert sent["stream_id"] == sender_start["stream_id"] and sent["sequence"] == 2
        assert (sent["group_id"], sent["message_id"], sent["epoch"], sent["sender_leaf"],
                sent["generation"], sent["transcript_index"]) == (gid, str(mid), 1, 0, 0, 1)
        _ = _chat(alice, retry, 1)
        _no_event(sender)

        before = _database_dump(bob_db)
        relay.corrupt.add(str(mid))
        _ = _chat(bob, ChatRequest(gid, "sync"), 0)
        _no_event(receiver)
        assert _database_dump(bob_db) == before
        relay.corrupt.clear()
        _ = _chat(bob, ChatRequest(gid, "sync"), 1)
        after = _database_dump(bob_db)
        received_text, received = _receive(receiver)
        assert _database_dump(bob_db) == after
        assert received["type"] == "message_received"
        assert received["stream_id"] == receiver_start["stream_id"] and received["sequence"] == 2
        shared = {"group_id", "message_id", "epoch", "sender_leaf", "generation", "transcript_index", "trace"}
        assert (sent["client_id"], received["client_id"]) == ("alice", "bob")
        if capture_steps:
            shared.add("demo_message_key")
            token = sent["demo_message_key"]
            assert isinstance(token, str)
            material = decode_message_key(token)
            trace = cast(DerivationTrace, sent["trace"])
            assert trace["kind"] == "real"
            assert trace["input_chain"]["generation"] == 0 and trace["next_chain"]["generation"] == 1
            assert len(trace["input_chain"]["value"]) == len(trace["next_chain"]["value"]) == 64
            bundle_matches_trace = (
                trace["message_key"] == material.key.hex() and trace["effective_nonce"] == material.nonce.hex()
            )
            assert bundle_matches_trace
            with relay.open("bob", demo_capture=True) as (client, store):
                state = client.restore_group_state(gid)
                secrets = state.epoch_secrets
                assert secrets is not None
                context = dumps(["6200 application v1", gid, 1, state.transcript_hash.hex()],
                                separators=(",", ":")).encode()
                chain = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=(
                    b"6200 application keys v1/chain/" + context + pack(">I", 0)
                )).derive(secrets.encryption_secret)
                assert trace.get("initial_chain_context") == context.hex()
                assert trace["input_chain"]["value"] == chain.hex()
                entry, = store.chat_entries(gid)
                assert MessageService().open_with_message_key(
                    entry.packet, state.transcript_hash, secrets.sender_data_secret,
                    state.require_active_signing_key, material,
                ) == body
                capture_json, _ = client.capture_chat(gid)
                later = DemoCapture.model_validate_json(capture_json)
                assert later.leaves[0] is not None and later.leaves[0].next_generation == 1
                assert b64encode(chain).decode() not in capture_json
                assert b64encode(secrets.encryption_secret).decode() not in capture_json
                assert token not in capture_json
            with _observer(bob, bob_feed) as late:
                current = _snapshot(late, gid)
                epoch_trace = _epoch_trace(current, gid, "bob", 1)
                assert epoch_trace["root_path_secret"] is None
                assert epoch_trace["sender_chains"] == [
                    {"sender_leaf": 0, "generation": 0, "value": chain.hex(), "group_context": context.hex()},
                    {"sender_leaf": 1, "generation": 0, "value": None, "group_context": None},
                ]
                observed, = cast(list[MessageEvent], current["recent_messages"])
                assert dict(observed) == {key: value for key, value in received.items()
                                          if key not in {"version", "stream_id", "sequence"}}
                _no_event(late)
            for db in (bob_db, tmp_path / "alice" / "client.sqlite"):
                dump = "\n".join(_database_dump(db))
                capture_persisted = any(value in dump.lower() for value in (material.key.hex(), material.nonce.hex()))
                capture_persisted |= token in dump
                assert not capture_persisted
        else:
            assert sent["trace"] is received["trace"] is None
            assert "demo_message_key" not in sent and "demo_message_key" not in received
            for start in (sender_start, receiver_start):
                assert "epoch_trace" not in cast(ProtocolSnapshot, start["snapshot"])
                assert "recent_messages" not in start
        assert set(sent) == set(received) == shared | {"type", "client_id", "version", "stream_id", "sequence"}
        observations_match = all(sent[key] == received[key] for key in shared)
        assert observations_match
        no_message_body = body not in sent_text and body not in received_text
        assert no_message_body

        _ = _chat(bob, ChatRequest(gid, "sync"), 1)
        _no_event(receiver)
        assert _database_dump(bob_db) == after


def test_seven_messages_rotate_independently_and_keep_original_epoch(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    alice_feed, bob_feed = (ProtocolFeed(capture_ratchet_steps=True) for _ in range(2))
    with (
        _worker(relay, "alice", alice_feed) as alice, _worker(relay, "bob", bob_feed) as bob,
        _observer(alice, alice_feed) as sender, _observer(bob, bob_feed) as receiver,
    ):
        _ = _snapshot(sender, gid)
        _ = _snapshot(receiver, gid)
        ids: list[object] = []
        previous_chain: ChainValue | None = None
        old_context = None
        for generation in range(7):
            _ = _chat(alice, ChatRequest(gid, "send", f"message {generation}"), generation + 1)
            _, event = _receive(sender)
            assert (event["type"], event["epoch"], event["generation"], event["sequence"]) == (
                "message_sent", 1, generation, generation + 2,
            )
            trace = cast(DerivationTrace, event["trace"])
            if generation == 0:
                old_context = trace.get("initial_chain_context")
            else:
                assert "initial_chain_context" not in trace
            if previous_chain is not None:
                consecutive_chains_match = trace["input_chain"] == previous_chain
                assert consecutive_chains_match
            previous_chain = trace["next_chain"]
            ids.append(event["message_id"])

        _, alice_epoch = _receive(sender)
        assert (alice_epoch["type"], alice_epoch["previous_epoch"], alice_epoch["epoch"],
                alice_epoch["sequence"]) == ("epoch_applied", 1, 2, 9)
        alice_rotation = _epoch_trace(alice_epoch, gid, "alice", 2)
        assert alice_rotation["root_path_secret"] is not None
        assert alice_rotation.get("epoch_seed") is not None
        assert all(chain["value"] is None for chain in alice_rotation["sender_chains"])
        snapshot = cast(ProtocolSnapshot, alice_epoch["snapshot"])
        assert snapshot["epoch"] == 2 and snapshot["nodes"][0]["next_generation"] == 0
        assert alice_epoch["changed_public_node_ids"]
        assert alice_epoch["membership_changes"] == []

        waiting = bob.request_protocol_snapshot(gid).result(timeout=3)
        assert waiting is not None and waiting.snapshot["epoch"] == 1
        _no_event(receiver)

        _ = _chat(bob, ChatRequest(gid, "sync"), 7)
        for generation, mid in enumerate(ids):
            _, event = _receive(receiver)
            assert (event["type"], event["epoch"], event["message_id"], event["generation"],
                    event["sequence"]) == ("message_received", 1, mid, generation, generation + 2)
        _, bob_epoch = _receive(receiver)
        assert (bob_epoch["type"], bob_epoch["previous_epoch"], bob_epoch["epoch"],
                bob_epoch["sequence"]) == ("epoch_applied", 1, 2, 9)
        assert bob_epoch["changed_public_node_ids"] == alice_epoch["changed_public_node_ids"]
        assert bob_epoch["membership_changes"] == []
        assert _epoch_trace(bob_epoch, gid, "bob", 2) == alice_rotation
        snapshot = cast(ProtocolSnapshot, bob_epoch["snapshot"])
        assert snapshot["client"]["id"] == "bob" and snapshot["nodes"][0]["next_generation"] == 0
        _ = _chat(bob, ChatRequest(gid, "sync"), 7)
        _no_event(receiver)
        _ = _chat(bob, ChatRequest(gid, "send", "new epoch, other sender"), 8)
        _, new_send = _receive(receiver)
        _ = _chat(alice, ChatRequest(gid, "sync"), 8)
        _, new_receive = _receive(sender)
        assert (new_send["client_id"], new_receive["client_id"]) == ("bob", "alice")
        assert (new_send["epoch"], new_send["sender_leaf"], new_send["generation"]) == (2, 1, 0)
        assert new_send["trace"] == new_receive["trace"]
        new_trace = cast(DerivationTrace, new_send["trace"])
        assert old_context is not None and "initial_chain_context" in new_trace
        assert new_trace["initial_chain_context"] != old_context
        encryption = alice_rotation["encryption_secret"]
        assert encryption is not None
        context = bytes.fromhex(new_trace["initial_chain_context"])
        expected = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=(
            b"6200 application keys v1/chain/" + context + pack(">I", 1)
        )).derive(bytes.fromhex(encryption))
        assert new_trace["input_chain"] == {"generation": 0, "value": expected.hex()}

        alice.change_membership(MembershipRequest("remove", gid, user_id="bob"))
        _, removed = _receive(sender)
        assert removed["type"] == "epoch_applied"
        assert (removed["previous_epoch"], removed["epoch"]) == (2, 3)
        changes = [{"leaf_index": 1, "previous_member_id": "bob", "member_id": None}]
        assert removed["membership_changes"] == changes
        assert cast(ProtocolSnapshot, removed["snapshot"])["nodes"][2]["occupied"] is False
        bob.change_membership(MembershipRequest("sync", gid))
        _, removed_peer = _receive(receiver)
        assert removed_peer["type"] == "epoch_applied" and removed_peer["epoch"] == 3
        assert removed_peer["membership_changes"] == changes
        assert removed_peer["snapshot"] is None and removed_peer["changed_public_node_ids"] is None


def test_archive_sync_confirms_a_pending_send_once_after_restart(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay)
    with relay.open("alice", protocol_feed=ProtocolFeed(capture_ratchet_steps=True)) as (alice, _):
        relay.lose_response = True
        with pytest.raises(ApiTransportError):
            _ = alice.send_chat(gid, "saved before restart")
        pending, = alice.chat_history(gid)

    feed = ProtocolFeed(capture_ratchet_steps=True)
    with _worker(relay, "alice", feed) as alice_worker, _observer(alice_worker, feed) as observer:
        initial = _snapshot(observer, gid)
        trace = _epoch_trace(initial, gid, "alice", 0)
        assert trace["encryption_secret"] is not None and trace["root_path_secret"] is None
        assert trace["sender_chains"][0]["value"] is None
        assert initial["recent_messages"] == []
        _ = _chat(alice_worker, ChatRequest(gid, "sync"), 1)
        _, event = _receive(observer)
        assert (event["type"], event["message_id"], event["generation"], event["transcript_index"]) == (
            "message_sent", str(pending.id), 0, 1,
        )
        assert event["trace"] is None and "demo_message_key" not in event
        _ = _chat(alice_worker, ChatRequest(gid, "retry", message_id=pending.id), 1)
        _ = _chat(alice_worker, ChatRequest(gid, "sync"), 1)
        _no_event(observer)
    assert len(relay.uploads) == 1


def test_handoff_gap_and_reconnect(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay)
    feed = ProtocolFeed(capacity=2, capture_ratchet_steps=True)
    pending: Queue[Future[SnapshotStart | None]] = Queue()

    def hold_snapshot(group_id: str) -> Future[SnapshotStart | None]:
        assert group_id == gid
        response: Future[SnapshotStart | None] = Future()
        pending.put(response)
        return response

    with _worker(relay, "alice", feed) as worker, listen_protocol(
        ProtocolWsSettings(port=0), hold_snapshot, feed,
    ) as port:
        assert port is not None
        with _connect(port) as observer:
            observer.send(_subscribe(gid))
            response = pending.get(timeout=3)
            start = worker.request_protocol_snapshot(gid).result(timeout=3)
            assert start is not None and start.snapshot["nodes"][0]["next_generation"] == 0
            _ = _chat(worker, ChatRequest(gid, "send", "during snapshot handoff"), 1)
            response.set_result(start)
            _, first = _receive(observer)
            _, event = _receive(observer)
            assert (first["type"], first["sequence"], event["type"], event["sequence"],
                    event["generation"]) == ("snapshot", 1, "message_sent", 2, 0)
            assert first["recent_messages"] == []

            observer.send(_subscribe(gid))
            response = pending.get(timeout=3)
            start = worker.request_protocol_snapshot(gid).result(timeout=3)
            for count in range(2, 5):
                _ = _chat(worker, ChatRequest(gid, "send", "overrun"), count)
            response.set_result(start)
            _, older = _receive(observer)
            _, gap = _receive(observer)
            assert (older["type"], older["sequence"], gap["code"], gap["sequence"]) == (
                "snapshot", 3, "event_gap", 4,
            )
            _ = _chat(worker, ChatRequest(gid, "send", "while unsubscribed"), 5)
            _no_event(observer)
        with _connect(port) as reconnected:
            reconnected.send(_subscribe(gid))
            response = pending.get(timeout=3)
            response.set_result(worker.request_protocol_snapshot(gid).result(timeout=3))
            _, fresh = _receive(reconnected)
            assert fresh["stream_id"] != first["stream_id"] and fresh["sequence"] == 1
            assert cast(ProtocolSnapshot, fresh["snapshot"])["nodes"][0]["next_generation"] == 5
            assert _epoch_trace(fresh, gid, "alice", 0)["sender_chains"][0]["value"] is None
            recent = cast(list[MessageEvent], fresh["recent_messages"])
            assert [message["generation"] for message in recent] == [3, 4]
            _ = _chat(worker, ChatRequest(gid, "send", "after reconnect"), 6)
            _, event = _receive(reconnected)
            assert (event["sequence"], event["generation"]) == (2, 5)


def test_disabled_chat_never_builds_event_payloads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")

    def unexpected(*args: object) -> None:
        raise AssertionError(args)

    monkeypatch.setattr("Client.messaging.chat_service.message_event", unexpected)
    monkeypatch.setattr("Client.membership.membership_service.epoch_event", unexpected)
    monkeypatch.setattr(RatchetStep, "capture", unexpected)
    with _worker(relay, "alice", None) as alice, _worker(relay, "bob", None) as bob:
        with listen_protocol(None, alice.request_protocol_snapshot) as port:
            assert port is None
            for count in range(1, 8):
                result = _chat(alice, ChatRequest(gid, "send", "chat still works"), count)
                assert result.history is not None and result.history[-1].index == count
            result = _chat(bob, ChatRequest(gid, "sync"), 7)
            assert result.status == "Up to date."
            for worker in (alice, bob):
                start = worker.request_protocol_snapshot(gid).result(timeout=3)
                assert start is not None and start.snapshot["epoch"] == 2
