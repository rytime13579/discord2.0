from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from pydantic import TypeAdapter
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from Server.main import app
from Server.models import BrowserAccount, FriendRequest, Friendship, User
from Server.schemas.browser_identity import BrowserSessionView
from Server.schemas.people import AccountView, DiscoveryResult, FriendRequestInbox

from .test_browser_auth import ACCOUNT, HEADERS, ORIGIN, bind
from .test_browser_auth import browser_settings as browser_settings
from .test_browser_auth import engine as engine

REQUESTS = "/api/browser/friend-requests"
FRIENDS = "/api/browser/friends"
DISCOVER = "/api/browser/discover"


def sign_in(client: TestClient, username: str, *, signup: bool = False) -> str:
    response = client.post(
        "/api/browser/signup" if signup else "/api/browser/signin",
        headers=HEADERS, json=ACCOUNT | {"username": username},
    )
    assert response.status_code == (201 if signup else 200), response.text
    session = BrowserSessionView.model_validate_json(response.content)
    return bind(client, Ed25519PrivateKey.generate(), session)


def discover(client: TestClient, term: str) -> list[DiscoveryResult]:
    response = client.get(DISCOVER, params={"q": term})
    assert response.status_code == 200, response.text
    assert response.headers["Cache-Control"] == "no-store"
    return TypeAdapter(list[DiscoveryResult]).validate_json(response.content)


def inbox(client: TestClient) -> FriendRequestInbox:
    response = client.get(REQUESTS)
    assert response.status_code == 200
    return FriendRequestInbox.model_validate_json(response.content)


def friends(client: TestClient) -> list[AccountView]:
    response = client.get(FRIENDS)
    assert response.status_code == 200
    return TypeAdapter(list[AccountView]).validate_json(response.content)


def send(client: TestClient, target: UUID) -> DiscoveryResult:
    response = client.post(REQUESTS, headers=HEADERS, json={"recipient_id": str(target)})
    assert response.status_code == 200, response.text
    return DiscoveryResult.model_validate_json(response.content)


def decide(client: TestClient, request_id: UUID, decision: str) -> int:
    return client.put(f"{REQUESTS}/{request_id}/decision", headers=HEADERS, json={"decision": decision}).status_code


def test_discovery_normalizes_usernames_and_keeps_protocol_directory(engine: Engine) -> None:
    with (
        TestClient(app, base_url=ORIGIN) as viewer,
        TestClient(app, base_url=ORIGIN) as peer,
        TestClient(app, base_url=ORIGIN) as anonymous,
    ):
        assert anonymous.get(DISCOVER, params={"q": "alpha"}).status_code == 401
        assert anonymous.get(REQUESTS).status_code == 401
        assert anonymous.get(FRIENDS).status_code == 401
        assert anonymous.post(REQUESTS, headers=HEADERS, json={"recipient_id": str(uuid4())}).status_code == 401
        assert decide(anonymous, uuid4(), "accept") == 401
        _ = sign_in(viewer, "  ALPHA-SELF  ", signup=True)
        _ = sign_in(peer, "Alpha_Peer", signup=True)
        peer_device = sign_in(peer, "  ALPHA_PEER ")
        with Session(engine) as db, db.begin():
            db.add(User(user_id="alpha-legacy", display_name="Alpha", signing_public_key=b"k" * 32, websocket_url=""))
        first, = discover(viewer, " \t@aLpHa_  ")
        assert (first.username, first.relationship) == ("alpha_peer", "none")
        assert discover(viewer, "alpha") == [first]
        assert discover(viewer, "alpha-self") == []
        assert discover(viewer, "username-missing") == []
        assert peer_device in viewer.get("/api/users").text
        assert "alpha-legacy" in viewer.get("/api/users").text
        assert viewer.get(DISCOVER, params={"q": "%"}).status_code == 422
        assert viewer.post(REQUESTS, json={"recipient_id": str(first.account_id)}).status_code == 403
        assert viewer.post(REQUESTS, headers=HEADERS, json={"recipient_id": str(uuid4())}).status_code == 404
        with Session(engine) as db:
            viewer_id = db.scalars(select(BrowserAccount.account_id).where(BrowserAccount.username == "alpha-self")).one()
        assert viewer.post(REQUESTS, headers=HEADERS, json={"recipient_id": str(viewer_id)}).status_code == 404


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_inbox_decisions_require_recipient_and_decline_allows_new_request() -> None:
    with (
        TestClient(app, base_url=ORIGIN) as alice,
        TestClient(app, base_url=ORIGIN) as bob,
        TestClient(app, base_url=ORIGIN) as bob_other,
        TestClient(app, base_url=ORIGIN) as outsider,
    ):
        _ = sign_in(alice, "friend-alice", signup=True)
        bob_device = sign_in(bob, "friend-bob", signup=True)
        assert sign_in(bob_other, "friend-bob") != bob_device
        _ = sign_in(outsider, "friend-outsider", signup=True)
        target, = discover(alice, "friend-bob")
        sender, = discover(bob, "friend-alice")
        assert send(alice, target.account_id).relationship == "sent"
        assert send(alice, target.account_id).relationship == "sent"
        assert send(bob, sender.account_id).relationship == "incoming"
        incoming, = inbox(bob_other).incoming
        assert inbox(bob).incoming == [incoming]
        assert inbox(alice).sent[0].request_id == incoming.request_id
        assert inbox(outsider) == FriendRequestInbox(incoming=[], sent=[])
        assert discover(bob_other, "friend-alice")[0].relationship == "incoming"
        assert decide(alice, incoming.request_id, "accept") == 404
        assert decide(outsider, incoming.request_id, "decline") == 404
        assert bob.put(f"{REQUESTS}/{incoming.request_id}/decision", json={"decision": "accept"}).status_code == 403
        assert decide(bob_other, incoming.request_id, "decline") == 204
        assert decide(bob, incoming.request_id, "decline") == 204
        assert decide(bob, incoming.request_id, "accept") == 409
        assert inbox(alice).sent == []
        assert friends(alice) == friends(bob) == []
        assert discover(alice, "friend-bob")[0].relationship == "none"
        _ = send(alice, target.account_id)
        retry, = inbox(bob).incoming
        assert retry.request_id != incoming.request_id


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_crossed_sends_and_concurrent_acceptance_create_one_mutual_friendship(engine: Engine) -> None:
    with (
        TestClient(app, base_url=ORIGIN) as alice,
        TestClient(app, base_url=ORIGIN) as alice_other,
        TestClient(app, base_url=ORIGIN) as bob,
        TestClient(app, base_url=ORIGIN) as bob_other,
        ThreadPoolExecutor(max_workers=3) as pool,
    ):
        _ = sign_in(alice, "race-alice", signup=True)
        _ = sign_in(alice_other, "race-alice")
        _ = sign_in(bob, "race-bob", signup=True)
        _ = sign_in(bob_other, "race-bob")
        a, = discover(bob, "race-alice")
        b, = discover(alice, "race-bob")
        sends_start = Barrier(3, timeout=10)

        def simultaneous_send(client: TestClient, account_id: UUID) -> str:
            _ = sends_start.wait()
            return send(client, account_id).relationship

        first = pool.submit(simultaneous_send, alice, b.account_id)
        duplicate = pool.submit(simultaneous_send, alice_other, b.account_id)
        crossed = pool.submit(simultaneous_send, bob, a.account_id)
        first_state = first.result(timeout=15)
        assert duplicate.result(timeout=15) == first_state
        assert {first_state, crossed.result(timeout=15)} == {"incoming", "sent"}
        recipient, recipient_other = (alice, alice_other) if first_state == "incoming" else (bob, bob_other)
        pending, = inbox(recipient).incoming
        assert inbox(recipient_other).incoming == [pending]
        assert decide(recipient, uuid4(), "accept") == 404
        decisions_start = Barrier(2, timeout=10)

        def accept(client: TestClient) -> int:
            _ = decisions_start.wait()
            return decide(client, pending.request_id, "accept")

        decision = pool.submit(accept, recipient)
        retry = pool.submit(accept, recipient_other)
        assert decision.result(timeout=15) == retry.result(timeout=15) == 204
        assert decide(recipient, pending.request_id, "decline") == 409
        for client, expected in ((alice, b), (alice_other, b), (bob, a), (bob_other, a)):
            assert friends(client) == [AccountView(account_id=expected.account_id, username=expected.username)]
            assert inbox(client) == FriendRequestInbox(incoming=[], sent=[])
            assert discover(client, expected.username)[0].relationship == "friend"
            assert send(client, expected.account_id).relationship == "friend"
        with Session(engine) as db:
            assert db.scalar(select(func.count()).select_from(FriendRequest)) == 1
            assert db.scalar(select(func.count()).select_from(Friendship)) == 1
