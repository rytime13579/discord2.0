from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi.testclient import TestClient
from pydantic import TypeAdapter
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session, sessionmaker

from SecurityPY import ClientSecurity, TrustedIdentity
from SecurityPY.tests.membership_wire import encode_commit, encode_welcome
from Server.core import dependencies
from Server.core.config import get_settings
from Server.main import app
from Server.models import BrowserAccount, BrowserDevice, BrowserSession, EpochMember, GroupInvitation, KeyPackage
from Server.models.api_credential import digest_api_token
from Server.routes import browser_auth as routes
from Server.routes.registrations import PeerRateLimit
from Server.schemas.browser_identity import BrowserDeviceView, BrowserSessionView
from Server.schemas.invitation_response import InvitationResponse
from Server.schemas.membership_delivery import MembershipInboxItem
from Server.schemas.public_key_package import PublicKeyPackagePayload, decode_binary, encode_binary
from Server.services.browser_auth import COOKIE

from .test_user_directory_and_key_packages import engine as engine

ORIGIN = "https://chat.test"
HEADERS = {"Origin": ORIGIN, "X-Chat-CSRF": "1"}
ACCOUNT = {"username": "same-account", "password": "a test-only strong passphrase"}


@pytest.fixture(autouse=True)
def browser_settings(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("SERVER_DATABASE_URL", "postgresql+psycopg://unused/test")
    monkeypatch.setenv("SERVER_PUBLIC_SIGNUP_ENABLED", "true")
    monkeypatch.setenv("SERVER_BROWSER_ORIGIN", ORIGIN)
    factory = sessionmaker(engine)
    monkeypatch.setattr(dependencies, "get_session_factory", lambda: factory)
    monkeypatch.setattr(routes, "signup_limit", PeerRateLimit(attempts=8))
    monkeypatch.setattr(routes, "login_limit", PeerRateLimit(attempts=12))
    get_settings.cache_clear()
    try:
        yield
    finally:
        get_settings.cache_clear()


def auth(c: TestClient, operation: str, account: dict[str, str] = ACCOUNT) -> BrowserSessionView:
    response = c.post("/api/browser/" + operation, headers=HEADERS, json=account)
    assert response.status_code == (201 if operation == "signup" else 200), response.text
    assert response.headers["Cache-Control"] == "no-store"
    assert response.cookies.get(COOKIE)
    return BrowserSessionView.model_validate_json(response.content)


def proof(key: Ed25519PrivateKey, session: BrowserSessionView) -> dict[str, str]:
    return {
        "signing_public_key_b64": encode_binary(key.public_key().public_bytes_raw()),
        "proof_b64": encode_binary(key.sign(b"6200 browser device v1\x00" + decode_binary(session.device_challenge))),
    }


def bind(c: TestClient, key: Ed25519PrivateKey, session: BrowserSessionView) -> str:
    response = c.post("/api/browser/device", headers=HEADERS, json=proof(key, session))
    assert response.status_code == 200, response.text
    device_id = BrowserSessionView.model_validate_json(response.content).device_id
    assert device_id is not None
    return device_id


def test_csrf_and_credentials_are_not_exposed(engine: Engine) -> None:
    with TestClient(app, base_url=ORIGIN) as c:
        for headers in ({}, {"Origin": ORIGIN}, HEADERS | {"Origin": "https://other.test"}):
            assert c.post("/api/browser/signup", headers=headers, json=ACCOUNT).status_code == 403
        invalid = c.post("/api/browser/signup", headers=HEADERS, json=ACCOUNT | {"password": "short"})
        assert invalid.status_code == 422
        assert "short" not in invalid.text
        signup = c.post("/api/browser/signup", headers=HEADERS, json=ACCOUNT)
        assert signup.status_code == 201
        cookie = signup.headers["Set-Cookie"].lower()
        assert all(part in cookie for part in ("httponly", "secure", "samesite=strict", "path=/", "max-age="))
        assert "domain=" not in cookie
        assert c.post("/api/browser/signup", headers=HEADERS, json=ACCOUNT).status_code == 409
        assert c.post("/api/browser/signin", headers=HEADERS, json=ACCOUNT | {"password": "wrong password"}).status_code == 401
        assert c.get("/api/users").status_code == 401
        assert c.post("/api/browser/session/renew", headers=HEADERS).status_code == 403
        token = c.cookies.get(COOKIE)
        assert token is not None
        with Session(engine) as db:
            account = db.scalars(select(BrowserAccount)).one()
            saved = db.scalars(select(BrowserSession)).one()
            assert account.password_hash != ACCOUNT["password"].encode()
            assert len(account.password_salt) == 16
            assert saved.token_digest == digest_api_token(token)
            assert saved.device_id is None


def test_device_proof_and_session_lifecycle(engine: Engine) -> None:
    key = Ed25519PrivateKey.generate()
    another = Ed25519PrivateKey.generate()
    with TestClient(app, base_url=ORIGIN) as first, TestClient(app, base_url=ORIGIN) as second:
        pending = auth(first, "signup")
        initial_token = first.cookies.get(COOKIE)
        device_id = bind(first, key, pending)
        assert first.cookies.get(COOKIE) != initial_token
        assert BrowserSessionView.model_validate_json(first.get("/api/browser/session").content).device_id == device_id
        candidate = auth(second, "signin")
        assert second.post("/api/browser/device", headers=HEADERS,
                           json=proof(another, candidate) | {"device_id": device_id}).status_code == 422
        assert second.post("/api/browser/device", headers=HEADERS, json=proof(key, pending)).status_code == 403
        false_proof = proof(another, candidate) | {"signing_public_key_b64": proof(key, candidate)["signing_public_key_b64"]}
        assert second.post("/api/browser/device", headers=HEADERS, json=false_proof).status_code == 403
        assert second.get("/api/users").status_code == 401
        other_id = bind(second, another, candidate)
        assert other_id != device_id
        with Session(engine) as db:
            assert db.get_one(BrowserDevice, device_id).account_id == db.get_one(BrowserDevice, other_id).account_id
        before = second.cookies.get(COOKIE)
        renew = second.post("/api/browser/session/renew", headers=HEADERS)
        assert renew.status_code == 200
        assert BrowserSessionView.model_validate_json(renew.content).device_id == other_id
        assert second.cookies.get(COOKIE) != before
        with TestClient(app, base_url=ORIGIN, cookies={COOKIE: before or ""}) as stale:
            assert stale.get("/api/users").status_code == 401

        token = second.cookies.get(COOKIE)
        assert token
        with Session(engine) as db, db.begin():
            _ = db.execute(update(BrowserSession).where(BrowserSession.token_digest == digest_api_token(token))
                           .values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
        assert second.get("/api/browser/session").status_code == 401
        assert second.get("/api/users").status_code == 401
        assert bind(second, another, auth(second, "signin")) == other_id
        assert first.delete(f"/api/browser/devices/{other_id}", headers=HEADERS).status_code == 204
        assert second.get("/api/users").status_code == 401
        assert other_id not in first.get("/api/users").text
        assert second.post("/api/browser/device", headers=HEADERS, json=proof(another, auth(second, "signin"))).status_code == 403
        current = first.cookies.get(COOKIE)
        assert first.post("/api/browser/signout").status_code == 403
        assert first.post("/api/browser/signout", headers=HEADERS).status_code == 204
        assert first.cookies.get(COOKIE) is None
        with TestClient(app, base_url=ORIGIN, cookies={COOKIE: current or ""}) as stale:
            assert stale.get("/api/browser/session").status_code == 401


def test_device_binding_and_revocation_are_account_scoped(monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app, base_url=ORIGIN) as owner, TestClient(app, base_url=ORIGIN) as outsider:
        owner_key = Ed25519PrivateKey.generate()
        device_id = bind(owner, owner_key, auth(owner, "signup"))
        other = ACCOUNT | {"username": "other-account"}
        created = outsider.post("/api/browser/signup", headers=HEADERS, json=other)
        pending = BrowserSessionView.model_validate_json(created.content)
        assert outsider.post("/api/browser/device", headers=HEADERS, json=proof(owner_key, pending)).status_code == 403
        other_id = bind(outsider, Ed25519PrivateKey.generate(), pending)
        assert other_id != device_id
        assert outsider.delete(f"/api/browser/devices/{device_id}", headers=HEADERS).status_code == 404
        assert owner.get("/api/users").status_code == 200
        monkeypatch.setenv("SERVER_PUBLIC_SIGNUP_ENABLED", "false")
        get_settings.cache_clear()
        assert outsider.post("/api/browser/signup", headers=HEADERS, json=other).status_code == 404
        assert outsider.post("/api/browser/signin", headers=HEADERS, json=other).status_code == 200


def test_device_names_can_be_missing_or_updated_without_changing_identity() -> None:
    devices = "/api/browser/devices"
    user_agent = "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36"
    with (
        TestClient(app, base_url=ORIGIN, headers={"User-Agent": ""}) as current,
        TestClient(app, base_url=ORIGIN) as other,
        TestClient(app, base_url=ORIGIN) as outsider,
    ):
        key = Ed25519PrivateKey.generate()
        device_id = bind(current, key, auth(current, "signup"))
        path = f"{devices}/{device_id}"
        row = BrowserDeviceView.model_validate(current.get(devices).json()[0])
        assert row == BrowserDeviceView(device_id=device_id, revoked=False, browser_name=None, os_name=None, label=None)
        pending = auth(other, "signin")
        assert other.patch(path, headers=HEADERS, json={"label": "Too soon"}).status_code == 403
        assert bind(other, Ed25519PrivateKey.generate(), pending) != device_id
        created = outsider.post("/api/browser/signup", headers=HEADERS, json=ACCOUNT | {"username": "outsider"})
        outsider_session = BrowserSessionView.model_validate_json(created.content)
        _ = bind(outsider, Ed25519PrivateKey.generate(), outsider_session)
        assert outsider.patch(path, headers=HEADERS, json={"label": "Foreign device"}).status_code == 404
        assert other.patch(path, json={"label": "No CSRF"}).status_code == 403
        assert other.patch(path, headers=HEADERS, json={"label": "x" * 65}).status_code == 422
        saved = other.patch(path, headers=HEADERS, json={"label": "  Pocket browser  "})
        assert saved.status_code == 200
        assert BrowserDeviceView.model_validate_json(saved.content).label == "Pocket browser"
        session = BrowserSessionView.model_validate_json(current.get("/api/browser/session").content)
        updated = current.post("/api/browser/device", headers=HEADERS | {"User-Agent": user_agent}, json=proof(key, session))
        assert updated.status_code == 200
        assert BrowserSessionView.model_validate_json(updated.content).device_id == device_id
        assert bind(current, key, auth(current, "signin")) == device_id
        removed_label = current.patch(path, headers=HEADERS, json={"label": " "})
        assert removed_label.status_code == 200
        assert BrowserDeviceView.model_validate_json(removed_label.content) == BrowserDeviceView(
            device_id=device_id, revoked=False, browser_name="Chrome", os_name="Android", label=None,
        )
        assert other.delete(path, headers=HEADERS).status_code == 204
        assert other.patch(path, headers=HEADERS, json={"label": "Revoked device"}).status_code == 404
        assert current.get(devices).status_code == 401


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_account_invitation_acceptance_binds_one_browser(engine: Engine) -> None:
    with (TestClient(app, base_url=ORIGIN) as issuer,
          TestClient(app, base_url=ORIGIN) as first,
          TestClient(app, base_url=ORIGIN) as second):
        issuer_session = auth(issuer, "signup", ACCOUNT | {"username": "inviter"})
        issuer_key = Ed25519PrivateKey.generate()
        issuer_id = bind(issuer, issuer_key, issuer_session)
        first_session = auth(first, "signup")
        second_session = auth(second, "signin")
        assert second_session.account_id == first_session.account_id
        clients = (first, second)
        keys = [Ed25519PrivateKey.generate() for _ in clients]
        device_ids = [bind(client, key, session) for client, key, session in
                      zip(clients, keys, (first_session, second_session), strict=True)]
        accounts = issuer.get("/api/browser/accounts")
        assert accounts.status_code == 200
        assert accounts.json() == [
            {"account_id": str(issuer_session.account_id), "username": "inviter"},
            {"account_id": str(first_session.account_id), "username": ACCOUNT["username"]},
        ]

        group = "/api/groups/account-invitation"
        assert issuer.put(group, headers=HEADERS, json={
            "group_name": "Account invitation", "policy": "equal-member",
            "founder_leaf_public_key": encode_binary(X25519PrivateKey.generate().public_key().public_bytes_raw()),
        }).status_code == 200
        address = {"invitee_account_id": str(first_session.account_id)}
        assert first.post(group + "/invitations", headers=HEADERS, json=address).status_code == 403
        assert issuer.post(group + "/invitations", headers=HEADERS,
                           json=address | {"invitee_user_id": device_ids[0]}).status_code == 422
        invited = issuer.post(group + "/invitations", headers=HEADERS, json=address)
        assert invited.status_code == 201, invited.text
        details = InvitationResponse.model_validate_json(invited.content)
        assert details.invitee_user_id is None
        assert details.inviter_user_id == issuer_id
        assert details.inviter_account_id == issuer_session.account_id
        assert details.invitee_account_id == first_session.account_id
        assert details.inviter_signing_public_key_b64 == encode_binary(issuer_key.public_key().public_bytes_raw())
        assert details.policy == "equal-member"
        assert issuer.post(group + "/invitations", headers=HEADERS, json=address).json() == invited.json()
        for client in clients:
            assert client.get("/api/invitations", params={"direction": "incoming"}).json() == [invited.json()]

        package_bodies: list[dict[str, object]] = []
        for user_id, key in zip(device_ids, keys, strict=True):
            peer = ClientSecurity(user_id, "Invited device", key.private_bytes_raw())
            package, = peer.generate_key_packages()
            public = PublicKeyPackagePayload.model_validate(package.public_package, from_attributes=True)
            package_bodies.append({"decision": "accept", "key_package": public.model_dump(mode="json")})
        path = f"/api/invitations/{details.invitation_id}"
        assert issuer.put(path + "/decision", headers=HEADERS, json=package_bodies[0]).status_code == 404
        assert first.put(path + "/decision", headers=HEADERS, json=package_bodies[1]).status_code == 422

        gate = Barrier(2)

        def accept(index: int) -> int:
            _ = gate.wait(timeout=5)
            return clients[index].put(path + "/decision", headers=HEADERS, json=package_bodies[index]).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(accept, range(2)))
        assert sorted(results) == [200, 409]
        winner = results.index(200)
        assert clients[winner].put(path + "/decision", headers=HEADERS, json=package_bodies[winner]).status_code == 200
        assert clients[1 - winner].put(path + "/decision", headers=HEADERS, json=package_bodies[winner]).status_code == 409
        claimed = issuer.post(path + "/claim", headers=HEADERS)
        assert claimed.status_code == 200
        assert claimed.json()["invitee_user_id"] == device_ids[winner]
        assert claimed.json()["key_package"] == package_bodies[winner]["key_package"]
        with Session(engine) as db:
            row = db.get_one(GroupInvitation, details.invitation_id)
            assert row.invitee_user_id == db.scalars(select(KeyPackage)).one().owner_user_id == device_ids[winner]

        assert clients[1 - winner].delete(f"/api/browser/devices/{device_ids[winner]}", headers=HEADERS).status_code == 204
        assert issuer.post(path + "/claim", headers=HEADERS).status_code == 409
        assert clients[winner].put(path + "/decision", headers=HEADERS, json=package_bodies[winner]).status_code == 401
        assert issuer.post(group + "/invitations", headers=HEADERS, json=address).status_code == 201


@pytest.mark.parametrize("engine", ["postgres"], indirect=True)
def test_same_account_devices_have_distinct_packages_leaves_and_delivery(engine: Engine) -> None:
    with TestClient(app, base_url=ORIGIN) as first, TestClient(app, base_url=ORIGIN) as second:
        keys = [Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()]
        alice = bind(first, keys[0], auth(first, "signup"))
        bob = bind(second, keys[1], auth(second, "signin"))
        founder = ClientSecurity(alice, "First device", keys[0].private_bytes_raw())
        peer = ClientSecurity(bob, "Second device", keys[1].private_bytes_raw())
        alice_package, = founder.generate_key_packages()
        bob_package, = peer.generate_key_packages()

        def publish(client: TestClient, owner: str, package: PublicKeyPackagePayload) -> int:
            return client.put(f"/api/users/{owner}/key-packages/{package.package_id}",
                              headers=HEADERS, json=package.model_dump(mode="json")).status_code

        alice_public = PublicKeyPackagePayload.model_validate(alice_package.public_package, from_attributes=True)
        bob_public = PublicKeyPackagePayload.model_validate(bob_package.public_package, from_attributes=True)
        assert publish(first, alice, alice_public) == 200
        assert publish(second, bob, bob_public) == 200
        assert publish(second, alice, alice_public) == 403
        assert publish(second, bob, alice_public) == 422
        group = "/api/groups/browser-group"
        assert first.put(group, json={"group_name": "Browser group"}).status_code == 403
        state = founder.create_group("browser-group", "Browser group")
        assert first.put(group, headers=HEADERS, json={
            "group_name": "Browser group", "policy": "equal-member",
            "founder_leaf_public_key": encode_binary(state.ratchet_tree.get_leaf(0).public_key),
        }).status_code == 200
        invitation = first.post(group + "/invitations", headers=HEADERS, json={"invitee_user_id": bob})
        assert invitation.status_code == 201
        invitation_id = str(InvitationResponse.model_validate_json(invitation.content).invitation_id)
        path = f"/api/invitations/{invitation_id}"
        assert second.put(path + "/decision", headers=HEADERS,
                          json={"decision": "accept", "key_package": bob_public.model_dump(mode="json")}).status_code == 409
        invitation_package, = peer.generate_key_packages()
        invitation_public = PublicKeyPackagePayload.model_validate(invitation_package.public_package, from_attributes=True)
        assert second.put(path + "/decision", headers=HEADERS,
                          json={"decision": "accept", "key_package": invitation_public.model_dump(mode="json")}).status_code == 200
        assert first.post(path + "/claim", headers=HEADERS).status_code == 200

        add = founder.add_member(state, invitation_package.public_package, TrustedIdentity(bob.encode(), peer.signing_public_key))
        joined = peer.join_group(add.welcome, invitation_package.private_package, TrustedIdentity(alice.encode(), founder.signing_public_key))
        assert add.state.own_leaf_index == 0 and joined.own_leaf_index == 1
        delivery_id = str(uuid4())
        founder_delivery_id = str(uuid4())
        publish_epoch = first.put(group + "/epochs/1", headers=HEADERS, json={
            "member_user_ids": [alice, bob], "invitation_id": invitation_id, "previous_message_count": 0,
            "membership": {"leaf_user_ids": [alice, bob], "deliveries": [{
                "delivery_id": delivery_id, "kind": "welcome", "recipient_user_id": bob,
                "payload": encode_binary(encode_welcome(add.welcome)),
            }, {
                "delivery_id": founder_delivery_id, "kind": "commit", "recipient_user_id": alice,
                "payload": encode_binary(encode_commit(add.commit)),
            }]},
        })
        assert publish_epoch.status_code == 200, publish_epoch.text
        with Session(engine) as db:
            assert set(db.scalars(select(EpochMember.user_id).where(EpochMember.epoch == 1))) == {alice, bob}
        inbox = "/api/membership-inbox"
        pending = second.get(inbox)
        founder_pending = first.get(inbox)
        assert pending.status_code == 200
        assert founder_pending.status_code == 200
        inbox_items = TypeAdapter(list[MembershipInboxItem])
        assert [str(item.delivery_id) for item in inbox_items.validate_json(pending.content)] == [delivery_id]
        assert [str(item.delivery_id) for item in inbox_items.validate_json(founder_pending.content)] == [founder_delivery_id]
        assert first.put(f"{inbox}/{founder_delivery_id}/ack", headers=HEADERS).status_code == 204
        assert first.get(inbox).json() == []
        assert first.put(f"{inbox}/{delivery_id}/ack", headers=HEADERS).status_code == 404
        assert second.post("/api/browser/session/renew", headers=HEADERS).status_code == 200
        assert second.get(inbox).json() == pending.json()
        assert second.put(f"{inbox}/{delivery_id}/ack", headers=HEADERS).status_code == 204
        assert bind(second, keys[1], auth(second, "signin")) == bob
        assert second.get(inbox).json() == []
        assert first.delete(f"/api/browser/devices/{bob}", headers=HEADERS).status_code == 204
        assert second.get(inbox).status_code == 401
        assert first.post(group + "/invitations", headers=HEADERS, json={"invitee_user_id": bob}).status_code == 404
