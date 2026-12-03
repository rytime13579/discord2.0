"""Exercise real local membership state and cryptography over offline HTTP."""

import json
from base64 import b64encode
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import astuple, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from secrets import token_bytes
from typing import TypedDict, cast
from uuid import UUID, uuid4

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from Security.models.user import User
from Security.services.message_services.message_service import MessageService

from Client.networking.api_client import ApiClient, ApiTransportError
from Client.backend.client_backend import ClientBackend
from Client.identity.service import IdentityService
from Client.models.accounts.user_profile import UserProfile
from Client.storage.state_store import ClientStateStore


class InvitationWire(TypedDict):
    invitation_id: str
    group_id: str
    group_name: str
    inviter_user_id: str
    invitee_user_id: str
    status: str
    created_at: str
    expires_at: str
    joined_epoch: int | None


class DeliveryWire(TypedDict):
    delivery_id: str
    recipient_user_id: str
    kind: str
    payload: str


class MembershipWire(TypedDict):
    leaf_user_ids: list[str | None]
    deliveries: list[DeliveryWire]


class PublicationWire(TypedDict):
    member_user_ids: list[str]
    invitation_id: str | None
    membership: MembershipWire


class DecisionWire(TypedDict):
    key_package: dict[str, str]


class Relay:
    def __init__(self, directory: Path) -> None:
        self.directory: Path = directory
        self.directory_entries: dict[str, dict[str, str]] = {}
        self.invitations: dict[str, InvitationWire] = {}
        self.packages: dict[str, dict[str, str]] = {}
        self.inbox: list[dict[str, object]] = []
        self.acknowledged: list[str] = []
        self.publications: dict[int, PublicationWire] = {}
        self.held_epochs: set[int] = set()
        self.fail_publication: bool = False
        self.replay: bool = False

    @contextmanager
    def open(
        self, user_id: str,
    ) -> Generator[tuple[ClientBackend, ClientStateStore], None, None]:
        identity_service = IdentityService()
        store = ClientStateStore(self.directory / user_id)
        api = ApiClient("http://example.test", transport=httpx.MockTransport(self.handle))
        backend = ClientBackend(store, identity_service, api, "ws://example.test")
        try:
            # These unit tests address peers by name. Start with a pending
            # identity and use the normal backend to complete registration.
            if store.load_identity() is None:
                store.save_pending_identity(identity_service.create_pending_identity(UserProfile(user_id, user_id.title())))
            if backend.get_registered_profile() is None:
                _ = backend.register(user_id.title())
            yield backend, store
        finally:
            api.close()
            store.close()

    def invite(self, group_id: str, invitee: str) -> UUID:
        invitation_id = uuid4()
        self.invitations[str(invitation_id)] = InvitationWire(
            invitation_id=str(invitation_id), group_id=group_id, group_name="Study",
            inviter_user_id="alice", invitee_user_id=invitee, status="pending",
            created_at="2026-11-28T12:00:00Z", expires_at="2026-11-29T12:00:00Z",
            joined_epoch=None,
        )
        return invitation_id

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.split("/")[2:]
        method = request.method

        if path == ["registration-challenges"]:
            return httpx.Response(201, json={
                "challenge_id": str(uuid4()), "challenge_b64": b64encode(token_bytes(32)).decode(),
                "expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
            })
        if path == ["registrations"]:
            body = cast(dict[str, str], json.loads(request.content))
            user_id = body["user_id"]
            user = {field: body[field] for field in ("user_id", "display_name", "websocket_url", "signing_public_key_b64")}
            self.directory_entries[user_id] = user
            return httpx.Response(201, json={"user": user, "api_token": user_id, "token_type": "Bearer"})

        _, token = request.headers["Authorization"].split()
        if path[-2:] == ["messages", "status"]:
            epoch = int(request.url.params["epoch"])
            return httpx.Response(200, json={"group_id": path[1], "epoch": epoch,
                "active_epoch": max(self.publications, default=0), "accepted": 0, "limit": 7})
        if path[-1:] == ["messages"]:
            return httpx.Response(200, json=[])
        if path == ["users"]:
            return httpx.Response(200, json=list(self.directory_entries.values()))
        if path[0] == "invitations":
            invitation = self.invitations[path[1]]
            if len(path) == 2:
                return httpx.Response(200, json=invitation)
            if path[2] == "decision":
                assert token == invitation["invitee_user_id"]
                body = cast(DecisionWire, json.loads(request.content))
                self.packages[path[1]] = body["key_package"]
                invitation["status"] = "accepted"
                return httpx.Response(200, json=invitation)
            assert path[2] == "claim" and token == "alice"
            invitation["status"] = "claimed"
            return httpx.Response(200, json={
                "invitation_id": path[1], "key_package": self.packages[path[1]],
            })
        if method == "PUT" and path[0] == "groups":
            group_id = path[1]
            if len(path) == 2:
                return httpx.Response(200, json={
                    "group_id": group_id, "group_name": "Study", "founder_user_id": token, "current_epoch": 0,
                })
            return self.publish(request, group_id, int(path[3]))
        if path == ["membership-inbox"]:
            return httpx.Response(200, json=[
                item for item in self.inbox if item["recipient_user_id"] == token
                and item["epoch"] not in self.held_epochs
                and (self.replay or item["delivery_id"] not in self.acknowledged)
            ])
        assert path[0] == "membership-inbox" and path[2] == "ack" and method == "PUT"
        with self.open(token) as (_, store):
            assert store.membership_delivery_applied(UUID(path[1]))
        self.acknowledged.append(path[1])
        return httpx.Response(204)

    def publish(self, request: httpx.Request, group_id: str, epoch: int) -> httpx.Response:
        body = cast(PublicationWire, json.loads(request.content))
        with self.open("alice") as (_, store):
            staged = store.load_staged_membership(group_id)
            assert staged is not None and staged.publication.epoch == epoch
        first = self.publications.setdefault(epoch, body)
        assert body == first
        if first is body:
            target = body["invitation_id"]
            if target is not None:
                self.invitations[target].update(status="completed", joined_epoch=epoch)
            for artifact in body["membership"]["deliveries"]:
                self.inbox.append({
                    **artifact, "group_id": group_id, "group_name": "Study", "founder_user_id": "alice",
                    "epoch": epoch, "leaf_user_ids": body["membership"]["leaf_user_ids"], "invitation_id": target,
                    "package_id": self.packages[target]["package_id"] if target is not None else None,
                })
        if self.fail_publication:
            self.fail_publication = False
            raise httpx.ReadTimeout("response lost", request=request)
        return httpx.Response(200, json={
            "group_id": group_id, "epoch": epoch, "member_user_ids": body["member_user_ids"],
        })


def _accept(relay: Relay, group_id: str, invitee: str) -> UUID:
    invitation = relay.invite(group_id, invitee)
    with relay.open(invitee) as (backend, _):
        assert backend.respond_to_invitation(invitation, "accept").status == "accepted"
        assert backend.list_groups() == []
    return invitation


def test_reconnect_retry_and_duplicate_welcome(tmp_path: Path) -> None:
    relay = Relay(tmp_path)
    with relay.open("alice") as (alice, _):
        group = alice.create_group("Study")
        invitation = _accept(relay, group.id, "bob")
        relay.fail_publication = True
        with pytest.raises(ApiTransportError):
            alice.complete_join(invitation)
        assert alice.restore_group_state(group.id).epoch == 0
    with relay.open("alice") as (alice, store):
        assert store.load_staged_membership(group.id) is not None
        alice.complete_join(invitation)
        assert store.load_staged_membership(group.id) is None
        alice_state = alice.restore_group_state(group.id)
    with relay.open("bob") as (bob, _):
        assert bob.sync_membership().applied == 1
        assert bob.list_groups() == [group]
    with relay.open("bob") as (bob, _):
        relay.replay = True
        assert bob.sync_membership().applied == 0
        assert bob.group_members(group.id) == ("alice", "bob")
        bob_state = bob.restore_group_state(group.id)
        assert bob_state.epoch == alice_state.epoch == 1
        assert bob_state.transcript_hash == alice_state.transcript_hash
        assert bob_state.epoch_secrets is not None and alice_state.epoch_secrets is not None
        assert astuple(bob_state.epoch_secrets) == astuple(alice_state.epoch_secrets)
    assert len(relay.inbox) == 1
    assert len(relay.acknowledged) == 2


def test_defer_gap_and_exclude_removed_member(tmp_path: Path) -> None:
    relay = Relay(tmp_path)
    with relay.open("alice") as (alice, alice_store), relay.open("bob") as (bob, _):
        group = alice.create_group("Study")
        alice.complete_join(_accept(relay, group.id, "bob"))
        assert bob.sync_membership().applied == 1
        alice.complete_join(_accept(relay, group.id, "charlie"))
        with relay.open("charlie") as (charlie, _):
            assert charlie.sync_membership().applied == 1
        alice.remove_member(group.id, "charlie")
        relay.held_epochs.add(2)
        assert bob.sync_membership().deferred == 1
        assert bob.restore_group_state(group.id).epoch == 1
        relay.held_epochs.clear()
        assert bob.sync_membership().applied == 2
        assert bob.group_members(group.id) == ("alice", "bob")
        old_state = bob.restore_group_state(group.id)
        alice.remove_member(group.id, "bob")
        new_state = alice.restore_group_state(group.id)
        assert new_state.epoch == old_state.epoch + 1
        assert old_state.epoch_secrets is not None and new_state.epoch_secrets is not None
        assert old_state.epoch_secrets.encryption_secret != new_state.epoch_secrets.encryption_secret
        identity = alice_store.load_identity()
        assert identity is not None
        key = Ed25519PrivateKey.from_private_bytes(identity.signing_private_key)
        messages = MessageService()
        encrypted = messages.encrypt(User("alice", "Alice", key), new_state, "Founder only")
        with pytest.raises(ValueError, match="epoch mismatch"):
            _ = messages.decrypt(old_state, encrypted)
        with pytest.raises(InvalidTag):
            _ = messages.decrypt(old_state, replace(encrypted, epoch=old_state.epoch))
        assert bob.sync_membership().applied == 1
        assert bob.list_groups() == []
        assert relay.inbox[-1]["kind"] == "removed" and relay.inbox[-1]["payload"] == ""
    with relay.open("bob") as (bob, _):
        assert bob.list_groups() == []
        with pytest.raises(ValueError, match="no longer a member"):
            _ = bob.restore_group_state(group.id)
