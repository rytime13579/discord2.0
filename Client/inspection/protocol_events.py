"""Allowlisted visualization events and a bounded local event history."""

from collections import deque
from dataclasses import dataclass
from itertools import islice, zip_longest
from threading import Lock
from typing import Literal, NotRequired, TypedDict
from uuid import UUID

from Inspector.backend.capture import encode_message_key
from Security.services.message_services.message_service import CapturedRatchetStep

from ..models.groups.membership import LeafRoster
from .protocol_snapshot import ProtocolSnapshot, SenderChainInitialization, SnapshotNode


class ChainValue(TypedDict):
    generation: int
    value: str


class DerivationTrace(TypedDict):
    kind: Literal["real"]
    input_chain: ChainValue
    message_key: str
    effective_nonce: str
    next_chain: ChainValue
    initial_chain_context: NotRequired[str]


class MessageEvent(TypedDict):
    type: Literal["message_sent", "message_received"]
    group_id: str
    client_id: str
    message_id: str
    epoch: int
    sender_leaf: int | None
    generation: int | None
    transcript_index: int | None
    trace: DerivationTrace | None
    demo_message_key: NotRequired[str]


class MembershipChange(TypedDict):
    leaf_index: int
    previous_member_id: str | None
    member_id: str | None


class EpochEvent(TypedDict):
    type: Literal["epoch_applied"]
    group_id: str
    client_id: str
    previous_epoch: int | None
    epoch: int
    snapshot: ProtocolSnapshot | None
    changed_public_node_ids: list[int] | None
    membership_changes: list[MembershipChange] | None


type ProtocolEvent = MessageEvent | EpochEvent


def message_event(
    kind: Literal["message_sent", "message_received"], group_id: str, message_id: UUID,
    epoch: int, leaf: int | None, generation: int | None, index: int | None,
    captured: CapturedRatchetStep | None = None, *, client_id: str,
) -> MessageEvent:
    event: MessageEvent = {
        "type": kind, "group_id": group_id, "message_id": str(message_id), "epoch": epoch,
        "client_id": client_id, "sender_leaf": leaf, "generation": generation, "transcript_index": index, "trace": None,
    }
    if captured is not None:
        event["generation"] = captured.generation
        event["trace"] = {
            "kind": "real",
            "input_chain": {"generation": captured.generation, "value": captured.input_chain_secret.hex()},
            "message_key": captured.message_key.key.hex(),
            "effective_nonce": captured.message_key.nonce.hex(),
            "next_chain": {"generation": captured.next_generation, "value": captured.next_chain_secret.hex()},
        }
        if captured.initial_chain_context is not None:
            event["trace"]["initial_chain_context"] = captured.initial_chain_context.hex()
        event["demo_message_key"] = encode_message_key(captured.message_key)
    return event


def _public_nodes(snapshot: ProtocolSnapshot) -> dict[int, tuple[int | str | None, ...]]:
    def public_fields(node: SnapshotNode) -> tuple[int | str | None, ...]:
        return node["parent_id"], node["left_id"], node["right_id"], node["public_key_fingerprint"]

    return {node["id"]: public_fields(node) for node in snapshot["nodes"]}


def epoch_event(
    group_id: str, previous_epoch: int | None, epoch: int,
    previous: ProtocolSnapshot | None, snapshot: ProtocolSnapshot | None,
    previous_roster: LeafRoster | None, roster: LeafRoster, *, client_id: str,
) -> EpochEvent:
    changed_nodes = None
    if previous is not None and snapshot is not None:
        before, after = _public_nodes(previous), _public_nodes(snapshot)
        changed_nodes = sorted(node_id for node_id in before.keys() | after.keys()
                               if before.get(node_id) != after.get(node_id))
    membership_changes: list[MembershipChange] | None = None
    if previous_roster is not None:
        membership_changes = [
            {"leaf_index": leaf, "previous_member_id": old, "member_id": new}
            for leaf, (old, new) in enumerate(zip_longest(previous_roster, roster))
            if old != new
        ]
    return {"type": "epoch_applied", "group_id": group_id, "client_id": client_id, "previous_epoch": previous_epoch,
            "epoch": epoch, "snapshot": snapshot, "changed_public_node_ids": changed_nodes,
            "membership_changes": membership_changes}


@dataclass(frozen=True, slots=True, repr=False)
class SnapshotStart:
    snapshot: ProtocolSnapshot
    cursor: int
    recent_messages: tuple[MessageEvent, ...] | None = None


class ProtocolFeed:
    """One client's bounded event ring. Network I/O never holds its lock."""

    def __init__(self, capacity: int = 64, *, capture_ratchet_steps: bool = False) -> None:
        if capacity < 1:
            raise ValueError("Protocol feed capacity must be positive.")
        self._events: deque[ProtocolEvent] = deque(maxlen=capacity)
        self._cursor: int = 0
        self._lock: Lock = Lock()
        self.capture_ratchet_steps: bool = capture_ratchet_steps

    def publish(self, event: ProtocolEvent) -> None:
        with self._lock:
            self._events.append(event)
            self._cursor += 1

    def start(self, snapshot: ProtocolSnapshot) -> SnapshotStart:
        """Pair a worker's applied state with observations retained at the stream handoff."""
        trace = snapshot.get("epoch_trace")
        with self._lock:
            cursor = self._cursor
            events = [
                event for event in self._events
                if event["group_id"] == snapshot["group"]["id"] and event["epoch"] == snapshot["epoch"]
                and event["client_id"] == snapshot["client"]["id"]
            ] if self.capture_ratchet_steps and trace is not None else []
        if trace is None or not self.capture_ratchet_steps:
            return SnapshotStart(snapshot, cursor)

        root = trace["root_path_secret"]
        seed = trace.get("epoch_seed")
        messages: list[MessageEvent] = []
        initial_chains: dict[int, tuple[str, str]] = {}
        for event in events:
            if event["type"] == "epoch_applied":
                applied = event["snapshot"]
                if applied is not None and "epoch_trace" in applied:
                    root = applied["epoch_trace"]["root_path_secret"]
                    if seed is None:
                        seed = applied["epoch_trace"].get("epoch_seed")
                continue
            messages.append(event)
            step, leaf = event["trace"], event["sender_leaf"]
            if step is not None and leaf is not None and "initial_chain_context" in step:
                initial_chains[leaf] = step["input_chain"]["value"], step["initial_chain_context"]
        chains: list[SenderChainInitialization] = []
        for chain in trace["sender_chains"]:
            observed = initial_chains.get(chain["sender_leaf"])
            if observed is not None:
                chain = chain.copy()
                chain["value"], chain["group_context"] = observed
            chains.append(chain)
        updated = snapshot.copy()
        updated["epoch_trace"] = {**trace, "root_path_secret": root, "sender_chains": chains}
        if seed is not None:
            updated["epoch_trace"]["epoch_seed"] = seed
        return SnapshotStart(updated, cursor, tuple(messages))

    def after(self, cursor: int, group_id: str) -> tuple[int, list[ProtocolEvent] | None]:
        with self._lock:
            end = self._cursor
            if cursor == end:
                return end, []
            start = end - len(self._events)
            if cursor < start:
                return end, None
            events = list(islice(self._events, cursor - start, None))
        return end, [event for event in events if event["group_id"] == group_id]
