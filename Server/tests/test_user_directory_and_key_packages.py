import os
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from Client.identity.service import IdentityService
from Client.models.accounts.local_identity import LocalIdentity
from Client.models.accounts.user_profile import UserProfile
from SecurityPY import PublicKeyPackage
from Server.core import dependencies
from Server.core.database import Base
from Server.main import app
from Server.models import KeyPackage
from Server.schemas.public_key_package import PublicKeyPackagePayload, encode_binary
from Server.schemas.registration_challenge_request import RegistrationChallengeRequest
from Server.schemas.registration_request import RegistrationRequest
from Server.services import registration

from .client_account import ClientAccount


@pytest.fixture
def engine(tmp_path: Path, request: pytest.FixtureRequest) -> Iterator[Engine]:
    if getattr(request, "param", "sqlite") == "sqlite":
        db = create_engine(f"sqlite:///{tmp_path / 'directory.db'}")
        try:
            Base.metadata.create_all(db)
            yield db
        finally:
            db.dispose()
        return

    if os.getenv("RUN_POSTGRES_TESTS") != "1":
        pytest.skip("Enable PostgreSQL to test independent concurrent sessions")

    raw = os.getenv("SERVER_MIGRATION_TEST_URL")
    if not raw or make_url(raw).database != "chat_demo_migration_test":
        pytest.fail(
            "Set SERVER_MIGRATION_TEST_URL to the disposable chat_demo_migration_test database"
        )

    schema = "directory_" + uuid4().hex
    admin = create_engine(raw)
    db = create_engine(raw, connect_args={"options": f"-c search_path={schema}"})

    try:
        with admin.begin() as conn:
            assert conn.scalar(select(func.current_database())) == "chat_demo_migration_test"
            _ = conn.exec_driver_sql(f"CREATE SCHEMA {schema}")

        try:
            with db.begin() as conn:
                cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
                cfg.attributes["connection"] = conn
                command.upgrade(cfg, "head")
            yield db
        finally:
            db.dispose()
            with admin.begin() as conn:
                _ = conn.exec_driver_sql(f"DROP SCHEMA {schema} CASCADE")
    finally:
        admin.dispose()


@pytest.fixture
def bob() -> ClientAccount:
    return ClientAccount("bob", "Bob")


@pytest.fixture
def alice() -> ClientAccount:
    return ClientAccount("alice", "Alice")


@pytest.fixture
def client(
    engine: Engine,
    alice: ClientAccount,
    bob: ClientAccount,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[TestClient]:
    factory = sessionmaker(engine)
    with factory() as db:
        for account in (alice, bob):
            register_test_account(db, account)
    monkeypatch.setattr(dependencies, "get_session_factory", lambda: factory)
    with TestClient(app) as c:
        yield c


class _SQLiteRegistrationClock:
    @staticmethod
    def now(_timezone: tzinfo | None = None) -> datetime:
        return datetime.now(UTC).replace(tzinfo=None)


def register_test_account(db: Session, account: ClientAccount) -> None:
    """Register a test-owned identity with the token expected by the route tests."""
    profile = UserProfile(account.user_id, account.display_name)
    identity = LocalIdentity(profile, account.signing_key.private_bytes_raw())
    public_key = IdentityService.public_key_bytes(identity)
    challenge = registration.issue(db, RegistrationChallengeRequest(
        user_id=profile.id, signing_public_key_b64=public_key,
    ))
    url = "ws://localhost:5555"
    signature = IdentityService.sign_registration_proof(identity, challenge.challenge_id, challenge.challenge_b64, url)
    token = "test-" + profile.id

    def issue_test_token(_size: int) -> str:
        return token

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(registration, "token_urlsafe", issue_test_token)
        if db.get_bind().dialect.name == "sqlite":
            # SQLite drops timezone information when it reloads the challenge.
            patch.setattr(registration, "datetime", _SQLiteRegistrationClock)
        result = registration.register(db, RegistrationRequest(
            user_id=profile.id, display_name=profile.display_name, websocket_url=url,
            signing_public_key_b64=public_key, challenge_id=challenge.challenge_id, proof_signature_b64=signature,
        ))
    assert result.api_token == token


def auth(user: str) -> dict[str, str]:
    return {"Authorization": "Bearer test-" + user}


def register(c: TestClient, user: str, url: str = "ws://localhost:5555") -> None:
    response = c.put(
        "/api/users/" + user,
        headers=auth(user),
        json={"display_name": user.title(), "websocket_url": url},
    )
    assert response.status_code == 200


def publish(c: TestClient, package: PublicKeyPackage, owner: str = "bob") -> int:
    data = PublicKeyPackagePayload.model_validate(package, from_attributes=True)
    return c.put(
        f"/api/users/{owner}/key-packages/{package.package_id}",
        headers=auth(owner),
        json=data.model_dump(mode="json"),
    ).status_code


def test_discovery_and_access(client: TestClient, alice: ClientAccount, bob: ClientAccount) -> None:
    register(client, "bob")
    register(client, "alice")
    register(client, "bob", "wss://bob.local/chat")

    assert client.get("/api/users", headers=auth("alice")).json() == [
        {"user_id": "alice", "display_name": "Alice", "websocket_url": "ws://localhost:5555",
         "signing_public_key_b64": encode_binary(alice.signing_key.public_key().public_bytes_raw())},
        {"user_id": "bob", "display_name": "Bob", "websocket_url": "wss://bob.local/chat",
         "signing_public_key_b64": encode_binary(bob.signing_key.public_key().public_bytes_raw())},
    ]
    assert client.get("/api/users").status_code == 401
    assert client.get("/api/users", headers=auth("unknown")).status_code == 401

    body = {"display_name": "Bob", "websocket_url": "ws://bob.local"}
    assert client.put("/api/users/bob", headers=auth("alice"), json=body).status_code == 403

    generated, = bob.security().generate_key_packages()
    package = generated.public_package
    assert publish(client, package, "alice") == 422
    data = PublicKeyPackagePayload.model_validate(package, from_attributes=True)
    path = "/api/users/bob/key-packages/" + package.package_id
    assert client.put(
        path, headers=auth("alice"), json=data.model_dump(mode="json")
    ).status_code == 403

    for change in (
        {"display_name": " "},
        {"websocket_url": "http://bob"},
        {"websocket_url": "ws://"},
    ):
        assert client.put(
            "/api/users/bob", headers=auth("bob"), json=body | change
        ).status_code == 422


def test_package_validation(client: TestClient, bob: ClientAccount) -> None:
    generated, = bob.security().generate_key_packages()
    package = generated.public_package
    assert publish(client, package, "unregistered") == 401

    register(client, "bob")
    body = PublicKeyPackagePayload.model_validate(
        package, from_attributes=True
    ).model_dump(mode="json")
    path = "/api/users/bob/key-packages/" + package.package_id

    for change in (
        {"credential": "%%%"},
        {"package_id": "different"},
        {"credential": "YQ=="},
    ):
        assert client.put(path, headers=auth("bob"), json=body | change).status_code == 422

    other, = ClientAccount("bob", "Bob").security().generate_key_packages()
    assert publish(client, other.public_package) == 422
    rejected = client.put(path, headers=auth("bob"), json=body | {"signature": encode_binary(bytes(64))})
    assert rejected.status_code == 422
    assert rejected.json() == {"detail": "Package failed identity or signature verification"}


@pytest.mark.parametrize("engine", ["sqlite", "postgres"], indirect=True)
def test_directory_round_trip_and_retries(
    client: TestClient, alice: ClientAccount, bob: ClientAccount, engine: Engine
) -> None:
    register(client, "alice")
    register(client, "bob")
    first_result, second_result = bob.security().generate_key_packages(2)
    first, second = first_result.public_package, second_result.public_package

    assert publish(client, first) == publish(client, first) == 200

    assert publish(client, second) == 200
    assert first_result.private_package.package_id == first.package_id
    assert first_result.private_package.init_private_key.public_key().public_bytes_raw() == first.init_public_key
    assert first_result.private_package.leaf_private_key.public_key().public_bytes_raw() == first.leaf_public_key

    changed = replace(second, package_id=first.package_id)
    assert publish(
        client, replace(changed, signature=bob.signing_key.sign(changed.serialize_unsigned()))
    ) == 409

    other, = alice.security().generate_key_packages()
    collision = replace(other.public_package, package_id=first.package_id)
    signed = replace(
        collision, signature=alice.signing_key.sign(collision.serialize_unsigned())
    )
    assert publish(client, signed, "alice") == 409

    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(KeyPackage)) == 2
        stored = db.get_one(KeyPackage, first.package_id)
        assert PublicKeyPackagePayload.model_validate(stored, from_attributes=True) == (
            PublicKeyPackagePayload.model_validate(first, from_attributes=True)
        )
