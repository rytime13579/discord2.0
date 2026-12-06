from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from httpx2 import Response
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from SecurityPY import ClientSecurity, ManagedGroupState, TrustedIdentity
from Server.core.config import get_settings
from Server.models import BrowserSession, EpochRotationTurn
from Server.models.api_credential import digest_api_token
from Server.schemas.public_key_package import encode_binary
from Server.schemas.rotation_turn import RotationTurn
from Server.services import browser_presence, epoch_rotation

from .client_account import ClientAccount
from .test_browser_auth import HEADERS
from .test_browser_delivery_retention import browser_account
from .test_equal_member_publication import prepare_invitation, publication, publish
from .test_group_registration_and_epoch_roster import race, register_equal, snapshots
from .test_user_directory_and_key_packages import alice as alice, auth, bob as bob, client as client, engine as engine

pytestmark = pytest.mark.parametrize("engine", ["postgres"], indirect=True)

GROUP = "/api/groups/demo"
BASE = GROUP + "/epochs/1"
NEXT = GROUP + "/epochs/2"
DEVICES = ("alice", "bob")
type RotationMembers = tuple[tuple[ClientSecurity, ManagedGroupState], tuple[ClientSecurity, ManagedGroupState], dict[str, UUID]]


def browser_headers(device: str) -> dict[str, str]:
    return HEADERS | {"Cookie": f"__Host-chat-session=rotation-test-{device}"}


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[datetime]]:
    monkeypatch.setenv("SERVER_BROWSER_ORIGIN", HEADERS["Origin"])
    get_settings.cache_clear()
    current = [datetime.now(UTC)]
    monkeypatch.setattr(epoch_rotation, "now", lambda: current[0])
    try:
        yield current
    finally:
        get_settings.cache_clear()


@pytest.fixture
def members(
    client: TestClient, engine: Engine, alice: ClientAccount, bob: ClientAccount, clock: list[datetime],
) -> RotationMembers:
    accounts = {device: browser_account(engine, device) for device in DEVICES}
    one, two = alice.security(), bob.security()
    initial = one.create_group("demo", "Chat")
    assert register_equal(client, initial.ratchet_tree.get_leaf(0).public_key).status_code == 200
    invitation, key = prepare_invitation(client, "alice", "bob", two)
    add = one.add_member(initial, key.public_package, TrustedIdentity(b"bob", two.signing_public_key))
    assert publish(client, 1, "alice", publication(
        add.commit, DEVICES[:1], DEVICES, invitation=invitation, welcome=add.welcome,
    )).status_code == 200
    joined = two.join_group(add.welcome, key.private_package, TrustedIdentity(b"alice", one.signing_public_key))

    sockets: dict[str, UUID] = {}
    with Session(engine) as db, db.begin():
        for device in reversed(DEVICES):
            session = BrowserSession(
                session_id=uuid4(), account_id=accounts[device], device_id=device,
                token_digest=digest_api_token("rotation-test-" + device), expires_at=clock[0] + timedelta(minutes=5),
            )
            db.add(session)
            db.flush()
            sockets[device] = uuid4()
            assert browser_presence.connect(db, session, sockets[device], clock[0] - timedelta(seconds=1))
    return (one, add.state), (two, joined), sockets


def advance_messages(
    client: TestClient, one: ClientSecurity, a: ManagedGroupState, two: ClientSecurity, b: ManagedGroupState, count: int,
) -> tuple[ManagedGroupState, ManagedGroupState]:
    for _ in range(count):
        sent = one.encrypt_message(a, "archived")
        assert client.put(f"{GROUP}/messages/{uuid4()}", headers=auth("alice"), json={
            "epoch": sent.envelope.epoch,
            "encrypted_sender_data": encode_binary(sent.envelope.encrypted_sender_data),
            "ciphertext": encode_binary(sent.envelope.ciphertext),
        }).status_code == 200
        a = sent.state
        b = two.decrypt_message(b, sent.envelope).state
    return a, b


def ready(client: TestClient, device: str, transcript: bytes) -> Response:
    return client.post(BASE + "/rotation", headers=browser_headers(device), json={
        "transcript_hash": encode_binary(transcript),
    })


def claim(client: TestClient, device: str, state: ManagedGroupState) -> RotationTurn:
    response = ready(client, device, state.transcript_hash)
    assert response.status_code == 200, response.text
    return RotationTurn.model_validate_json(response.content)


def test_same_start_uses_device_id_and_disconnect_hands_off_to_another_browser(
    client: TestClient, engine: Engine, clock: list[datetime],
    members: RotationMembers,
) -> None:
    (one, a), (two, b), sockets = members
    a, b = advance_messages(client, one, a, two, b, 6)
    assert ready(client, "alice", a.transcript_hash).status_code == 409
    a, b = advance_messages(client, one, a, two, b, 1)
    stale = ready(client, "bob", bytes(32))
    assert stale.status_code == 409 and stale.headers["X-Archive-Rejection"] == "epoch-changed"
    wait = claim(client, "bob", b)
    assert wait.token is None and wait.retry_after_ms == 3000
    first = claim(client, "alice", a).token
    assert first and claim(client, "alice", a).token == first
    a_rotate = publication(one.rotate_epoch(a).commit, DEVICES, DEVICES, message_count=7)
    b_rotate = publication(two.rotate_epoch(b).commit, DEVICES, DEVICES, message_count=7)
    premature = client.put(NEXT, headers=browser_headers("bob"), json=b_rotate | {"rotation_token": str(first)})
    assert premature.status_code == 409 and premature.headers["X-Archive-Rejection"] == "rotation-turn"
    with Session(engine) as db, db.begin():
        browser_presence.disconnect(db, "alice", sockets["alice"], clock[0])
    second = claim(client, "bob", b).token
    assert second and second != first
    attempts = (a_rotate | {"rotation_token": str(first)}, b_rotate | {"rotation_token": str(second)})
    responses = race(lambda index: client.put(NEXT, headers=browser_headers(DEVICES[index]), json=attempts[index]))
    assert [response.status_code for response in responses] == [409, 200]
    clock[0] += epoch_rotation.TURN_DURATION
    assert client.put(NEXT, headers=browser_headers("bob"), json=attempts[1]).status_code == 200
    assert snapshots(engine) == {0: ["alice"], 1: list(DEVICES), 2: list(DEVICES)}
    with Session(engine) as db:
        assert db.get(EpochRotationTurn, ("demo", 1)) is None


def test_expired_turn_hands_off_and_removal_can_win_the_same_epoch(
    client: TestClient, engine: Engine, clock: list[datetime],
    members: RotationMembers,
) -> None:
    (one, a), (two, b), _ = members
    a, b = advance_messages(client, one, a, two, b, 7)
    assert claim(client, "bob", b).token is None
    clock[0] += epoch_rotation.TURN_DURATION
    second = claim(client, "bob", b).token
    assert second and claim(client, "alice", a).token is None

    rotate = publication(two.rotate_epoch(b).commit, DEVICES, DEVICES, message_count=7)
    remove = publication(one.remove_member(a, 1).commit, DEVICES, ["alice", None], message_count=7)
    attempts = (remove, rotate | {"rotation_token": str(second)})
    responses = race(lambda index: client.put(NEXT, headers=browser_headers(DEVICES[index]), json=attempts[index]))
    assert sorted(response.status_code for response in responses) == [200, 409]
    winner = next(index for index, response in enumerate(responses) if response.status_code == 200)
    assert responses[1 - winner].headers["X-Archive-Rejection"] == "epoch-changed"
    assert client.put(NEXT, headers=browser_headers(DEVICES[winner]), json=attempts[winner]).status_code == 200
    assert snapshots(engine) == {0: ["alice"], 1: list(DEVICES), 2: list(DEVICES[:winner + 1])}
    with Session(engine) as db:
        assert db.get(EpochRotationTurn, ("demo", 1)) is None
