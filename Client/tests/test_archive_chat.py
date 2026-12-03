"""Exercise archive retry and catch-up with real keys and temporary SQLite."""

import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import TypedDict, cast, override
from uuid import uuid4

import httpx
import pytest

from Client.networking.api_client import ApiHttpError, ApiMalformedResponseError, ApiTransportError
from Client.membership.membership_codec import decode_state, encode_state
from Client.tests.test_membership import Relay, _accept  # pyright: ignore[reportPrivateUsage]


class Envelope(TypedDict):
    epoch: int
    ciphertext: str
    encrypted_sender_data: str


class ChatRelay(Relay):
    def __init__(self, directory: Path) -> None:
        super().__init__(directory)
        self.archive: dict[str, tuple[int, Envelope]] = {}
        self.uploads: list[tuple[str, bytes]] = []
        self.hidden: set[str] = set()
        self.corrupt: set[str] = set()
        self.lose_response: bool = False
        self.bad_receipt: bool = False
        self.before_upload: Callable[[], None] | None = None

    @override
    def handle(self, request: httpx.Request) -> httpx.Response:
        parts = request.url.path.split("/")
        if len(parts) < 5 or parts[4] != "messages":
            return super().handle(request)
        assert request.headers["Authorization"] in {"Bearer alice", "Bearer bob", "Bearer charlie"}
        gid = parts[3]
        active = max(self.publications, default=0)
        if parts[-1] == "status":
            epoch = int(request.url.params["epoch"])
            accepted = sum(packet["epoch"] == epoch for _, packet in self.archive.values())
            return httpx.Response(200, json={"group_id": gid, "epoch": epoch, "active_epoch": active,
                                             "accepted": accepted, "limit": 7})
        if request.method == "PUT":
            mid = parts[5]
            packet = cast(Envelope, json.loads(request.content))
            assert set(packet) == {"epoch", "ciphertext", "encrypted_sender_data"}
            self.uploads.append((mid, request.content))
            if self.before_upload is not None:
                hook, self.before_upload = self.before_upload, None
                hook()
            if mid not in self.archive:
                if packet["epoch"] != active:
                    return httpx.Response(409, headers={"X-Archive-Rejection": "epoch-closed"})
                if sum(item["epoch"] == active for _, item in self.archive.values()) >= 7:
                    return httpx.Response(409, headers={"X-Archive-Rejection": "epoch-full"})
            idx, envelope = self.archive.setdefault(mid, (len(self.archive) + 1, packet))
            assert envelope == packet
            if self.lose_response:
                self.lose_response = False
                raise httpx.ReadTimeout("Response lost", request=request)
            return httpx.Response(200, json={"group_id": gid, "message_id": str(uuid4()) if self.bad_receipt else mid,
                                             "transcript_index": idx})
        if len(parts) == 5:
            return httpx.Response(200, json=[
                {"transcript_index": idx, "message_id": mid, "epoch": packet["epoch"]}
                for mid, (idx, packet) in self.archive.items() if mid not in self.hidden
            ])
        index = int(parts[5])
        mid, packet = next((mid, packet) for mid, (idx, packet) in self.archive.items() if idx == index)
        body = {**packet, "transcript_index": index, "message_id": mid, "group_id": gid}
        if mid in self.corrupt:
            body["ciphertext"] = "YQ=="
        return httpx.Response(200, json=body)


def joined(relay: ChatRelay, *members: str) -> str:
    with relay.open("alice") as (alice, _):
        gid = alice.create_group("Study").id
        for user in members:
            alice.complete_join(_accept(relay, gid, user))
    for user in members:
        with relay.open(user) as (client, _):
            _ = client.sync_membership()
    return gid


def test_lost_receipt_restart_and_next_generation(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    with relay.open("alice") as (alice, store):
        relay.lose_response = True
        with pytest.raises(ApiTransportError):
            _ = alice.send_chat(gid, "one")
        pending, = alice.chat_history(gid)
        assert pending.index is None
        before = store.chat_snapshot(gid, 1)
        assert before is not None and decode_state(before)[0].epoch_message_count == 1

    with relay.open("alice") as (alice, store):
        assert alice.retry_chat(gid, pending.id).index == 1
        assert relay.uploads[0] == relay.uploads[1]
        assert alice.sync_chat(gid).received == 0
        assert store.chat_snapshot(gid, 1) == before
        assert [m.body for m in alice.chat_history(gid)] == ["one"]

    with relay.open("bob") as (bob, _):
        assert bob.sync_chat(gid).received == 1
    with relay.open("bob") as (bob, _), relay.open("alice") as (alice, _):
        assert bob.sync_chat(gid).received == 0
        assert [m.body for m in bob.chat_history(gid)] == ["one"]
        assert alice.send_chat(gid, "two").index == 2
        assert bob.sync_chat(gid).received == 1
        assert [m.body for m in bob.chat_history(gid)] == ["one", "two"]


def test_gap_corruption_other_epoch_and_independent_chain(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob", "charlie")
    with relay.open("alice") as (alice, _), relay.open("charlie") as (charlie, _), relay.open("bob") as (bob, store):
        first = alice.send_chat(gid, "one")
        second = alice.send_chat(gid, "two")
        _ = charlie.send_chat(gid, "independent")
        relay.hidden.add(str(first.id))
        later = uuid4()
        relay.archive[str(later)] = (4, {"epoch": 3, "ciphertext": "YQ==", "encrypted_sender_data": "YQ=="})
        result = bob.sync_chat(gid)
        assert result.received == 1 and result.missing_generation == (second.id,)
        assert result.other_epoch == (later,)
        before = store.chat_snapshot(gid, 2)
        relay.hidden.clear()
        relay.corrupt.add(str(first.id))
        assert bob.sync_chat(gid).invalid == (first.id,)
        assert store.chat_snapshot(gid, 2) == before
        relay.corrupt.clear()
        assert bob.sync_chat(gid).received == 2
        assert bob.sync_chat(gid).other_epoch == (later,)
        assert [m.body for m in bob.chat_history(gid)] == ["one", "two", "independent"]


def test_transaction_failure_and_bad_receipt(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    with relay.open("alice") as (alice, store), sqlite3.connect(tmp_path / "alice" / "client.sqlite") as db:
        _ = db.execute("""CREATE TRIGGER fail_chat BEFORE INSERT ON chat_epoch
            BEGIN SELECT RAISE(ABORT, 'test failure'); END""")
        with pytest.raises(sqlite3.IntegrityError):
            _ = alice.send_chat(gid, "one")
        assert not relay.uploads and not alice.chat_history(gid)
        assert store.chat_snapshot(gid, 1) is None
        _ = db.execute("DROP TRIGGER fail_chat")
        relay.bad_receipt = True
        with pytest.raises(ApiMalformedResponseError):
            _ = alice.send_chat(gid, "one")
        entry, = alice.chat_history(gid)
        assert entry.index is None
        assert alice.sync_chat(gid).received == 0
        assert alice.chat_history(gid)[0].index == 1

    with relay.open("bob") as (bob, store), sqlite3.connect(tmp_path / "bob" / "client.sqlite") as db:
        _ = db.execute("""CREATE TRIGGER fail_chat BEFORE INSERT ON chat_epoch
            BEGIN SELECT RAISE(ABORT, 'test failure'); END""")
        with pytest.raises(sqlite3.IntegrityError):
            _ = bob.sync_chat(gid)
        assert not bob.chat_history(gid) and store.chat_snapshot(gid, 1) is None
        _ = db.execute("DROP TRIGGER fail_chat")
        assert bob.sync_chat(gid).received == 1


def test_genesis_and_version_one_snapshots(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    with relay.open("alice") as (alice, store):
        gid = alice.create_group("Study").id
        for number in range(7):
            _ = alice.send_chat(gid, str(number))
        snapshot = store.chat_snapshot(gid, 0)
        assert snapshot is not None and decode_state(snapshot)[0].epoch_message_count == 7
    with relay.open("alice") as (alice, _):
        with pytest.raises(ValueError, match="rotation is required"):
            _ = alice.send_chat(gid, "eight")
        alice.complete_join(_accept(relay, gid, "bob"))
        state = alice.restore_group_state(gid)
        data = cast(dict[str, object], json.loads(encode_state(state, ("alice", "bob"))))
        data["version"] = 1
        del data["ratchets"]
        restored, roster = decode_state(json.dumps(data).encode())
        assert restored.epoch == 1 and roster == ("alice", "bob")
        assert restored.epoch_message_count == 0


def test_migrate_v4_keeps_staged_membership_and_private_package(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    with relay.open("alice") as (alice, store):
        gid = alice.create_group("Study").id
        invitation_id = _accept(relay, gid, "bob")
        relay.fail_publication = True
        with pytest.raises(ApiTransportError):
            alice.complete_join(invitation_id)
        staged = store.load_staged_membership(gid)
        assert staged is not None
    for user in ("alice", "bob"):
        with sqlite3.connect(tmp_path / user / "client.sqlite") as db:
            _ = db.execute("DROP TABLE chat_entry")
            _ = db.execute("DROP TABLE chat_epoch")
            _ = db.execute("PRAGMA user_version = 4")
    with relay.open("alice") as (alice, store):
        assert store.load_staged_membership(gid) == staged
        alice.complete_join(invitation_id)
    with relay.open("bob") as (bob, _):
        assert bob.sync_membership().applied == 1
        assert bob.chat_history(gid) == ()


def test_rotation_restart_and_offline_catch_up(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    with relay.open("bob") as (bob, _):
        relay.lose_response = True
        with pytest.raises(ApiTransportError):
            _ = bob.send_chat(gid, "from Bob")
        pending, = bob.chat_history(gid)
        original = relay.uploads[-1]
    with relay.open("alice") as (alice, store):
        for number in range(6):
            _ = alice.send_chat(gid, f"before {number}")
        relay.fail_publication = True
        with pytest.raises(ApiTransportError):
            _ = alice.sync_chat(gid)
        staged = store.load_staged_membership(gid)
        assert staged is not None and staged.publication.epoch == 2

    with relay.open("alice") as (alice, store):
        _ = alice.sync_chat(gid)
        assert store.load_staged_membership(gid) is None
        assert store.chat_snapshot(gid, 1) is None
        assert len(relay.publications) == 2
        assert relay.publications[2]["membership"]["deliveries"][0]["delivery_id"] == str(
            staged.publication.deliveries[0].delivery_id
        )
        _ = alice.send_chat(gid, "after")
        expected = [entry.body for entry in alice.chat_history(gid)]

    with relay.open("bob") as (bob, store):
        assert bob.retry_chat(gid, pending.id).index == 1
        assert relay.uploads[-1] == original
        missing = relay.uploads[1][0]
        relay.hidden.add(missing)
        relay.held_epochs.add(2)
        assert bob.sync_chat(gid).other_epoch
        assert bob.restore_group_state(gid).epoch == 1
        relay.held_epochs.clear()
        assert bob.sync_chat(gid).deferred_membership == 1
        assert bob.restore_group_state(gid).epoch == 1
        assert store.chat_snapshot(gid, 1) is not None

    with relay.open("bob") as (bob, store):
        relay.hidden.clear()
        relay.replay = True
        assert bob.sync_chat(gid).deferred_membership == 0
        assert bob.restore_group_state(gid).epoch == 2
        assert store.chat_snapshot(gid, 1) is None
        assert [entry.body for entry in bob.chat_history(gid)] == expected
        assert bob.sync_chat(gid).received == 0
        assert len(bob.chat_history(gid)) == 8


def test_recover_losing_boundary_send_as_one_logical_message(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    with relay.open("alice") as (alice, _), relay.open("bob") as (bob, _):
        for number in range(6):
            _ = alice.send_chat(gid, str(number))

        def take_last_slot() -> None:
            _ = alice.send_chat(gid, "winner")

        relay.before_upload = take_last_slot
        with pytest.raises(ApiHttpError) as error:
            _ = bob.send_chat(gid, "recover me")
        assert error.value.archive_rejection == "epoch-full"
        rejected, = bob.chat_history(gid)
        assert bob.sync_chat(gid).waiting_for_founder
        assert str(rejected.id) not in relay.archive
        _ = alice.sync_chat(gid)

    with relay.open("bob") as (bob, _):
        with pytest.raises(ValueError, match="Apply the newer epoch"):
            _ = bob.recover_chat(gid, rejected.id)
        _ = bob.sync_chat(gid)
        result = bob.recover_chat(gid, rejected.id)
        assert result.id != rejected.id and result.replaces == rejected.id
        assert result.packet.epoch == 2 and result.index == 8
        assert bob.recover_chat(gid, rejected.id) == result
        assert [item.body for item in bob.chat_history(gid)].count("recover me") == 1
    with relay.open("alice") as (alice, _):
        assert alice.sync_chat(gid).received == 1
        assert alice.chat_history(gid)[-1].body == "recover me"


def test_v5_migration_keeps_pending_envelope_and_sender_state(tmp_path: Path) -> None:
    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    with relay.open("alice") as (alice, store):
        relay.lose_response = True
        with pytest.raises(ApiTransportError):
            _ = alice.send_chat(gid, "before migration")
        pending, = alice.chat_history(gid)
        snapshot = store.chat_snapshot(gid, 1)
    with sqlite3.connect(tmp_path / "alice" / "client.sqlite") as db:
        _ = db.execute("DROP INDEX chat_replacement")
        _ = db.execute("ALTER TABLE chat_entry DROP COLUMN replaces")
        _ = db.execute("CREATE UNIQUE INDEX pending_chat ON chat_entry(gid) WHERE idx IS NULL")
        _ = db.execute("PRAGMA user_version = 5")
    with relay.open("alice") as (alice, store):
        assert alice.chat_history(gid) == (pending,)
        assert store.chat_snapshot(gid, 1) == snapshot
        assert alice.retry_chat(gid, pending.id).index == 1
        assert relay.uploads[0] == relay.uploads[1]


def test_demo_capture_two_clients(tmp_path: Path) -> None:
    from Inspector.backend.capture import DemoCapture

    relay = ChatRelay(tmp_path)
    gid = joined(relay, "bob")
    with relay.open("alice", True) as (alice, _):
        _ = alice.send_chat(gid, "one")
    for member in ("alice", "bob"):
        with relay.open(member, True) as (backend, store):
            _ = backend.sync_chat(gid)
            saved = store.chat_snapshot(gid, backend.chat_epoch(gid))
            capture = DemoCapture.model_validate_json(backend.capture_chat(gid)[0])
            assert capture.metadata.user_id == member and capture.metadata.last_transcript_index == 1
            assert store.chat_snapshot(gid, backend.chat_epoch(gid)) == saved
    with relay.open("alice", True) as (alice, _), relay.open("bob", True) as (bob, _):
        for number in range(6):
            _ = alice.send_chat(gid, str(number))
        _ = alice.sync_chat(gid)
        with pytest.raises(ValueError, match="Sync"):
            _ = bob.capture_chat(gid)
