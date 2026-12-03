import sqlite3
from base64 import b64decode, b64encode
from collections.abc import Callable, Generator, Iterator
from contextlib import closing, contextmanager
from json import loads
from pathlib import Path
from struct import pack
from typing import cast
from uuid import UUID

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from Client.networking.api_client import ApiClient, ApiHttpError, ApiMalformedResponseError, ApiTransportError
from Client.backend.client_backend import ClientBackend, GroupStateMismatch
from Client.identity.service import IdentityService
from Client.models.groups.group_summary import GroupSummary
from Client.models.groups.local_group import LocalGroup
from Client.models.invitations.server_invitation import ServerInvitationStatus
from Client.models.accounts.user_profile import UserProfile
from Client.ui.signup_frontend import SignupController, SignupResult, SignupState, SignupWorker
from Client.storage.state_store import ClientStateStore
from Security.models.key_models.key_package import PublicKeyPackage
from Security.services.group_services.group_service_helpers.group_state_codec import encode_epoch_zero
from Security.services.group_services.key_services.key_package_service import KeyPackageService, TrustedIdentity

_ORIGIN = "http://server:8000"
_URL = "wss://EXAMPLE.test:443/chat?room=study%20group"
_NAME = "Ryán 李"
_TOKEN = "issued-test-token"
_CHALLENGES = "/api/registration-challenges"
_REGISTRATIONS = "/api/registrations"
_FIRST_ID = UUID(int=1)
_SECOND_ID = UUID(int=2)
_NONCE = b"\x00\xff" * 16


@pytest.fixture
def store(tmp_path: Path) -> Iterator[ClientStateStore]:
    with closing(ClientStateStore(tmp_path)) as state_store:
        yield state_store


@contextmanager
def _backend(
    state_store: ClientStateStore, handler: Callable[[httpx.Request], httpx.Response]
) -> Generator[ClientBackend, None, None]:
    with closing(ApiClient(_ORIGIN, transport=httpx.MockTransport(handler))) as api:
        yield ClientBackend(state_store, IdentityService(), api, _URL)


def _no_requests(request: httpx.Request) -> httpx.Response:
    pytest.fail(f"Unexpected HTTP request to {request.url.path}")


def _body(request: httpx.Request) -> dict[str, str]:
    return cast(dict[str, str], loads(request.content))


def _challenge(challenge_id: UUID, nonce: bytes) -> httpx.Response:
    return httpx.Response(201, json={
        "challenge_id": str(challenge_id),
        "challenge_b64": b64encode(nonce).decode("ascii"),
        "expires_at": "2026-12-01T12:00:00Z",
    })


def _registered(data: dict[str, str], **user_changes: str) -> httpx.Response:
    user = {key: data[key] for key in ("user_id", "display_name", "websocket_url", "signing_public_key_b64")}
    user.update(user_changes)
    return httpx.Response(201, json={"user": user, "api_token": _TOKEN, "token_type": "Bearer"})


def test_signup_persists_pending_identity_before_http_and_signs_proof(
    store: ClientStateStore, tmp_path: Path
) -> None:
    paths: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        paths.append(path)
        data = _body(request)
        # A second store observes the committed identity and can acquire a write lock.
        with closing(ClientStateStore(tmp_path)) as observer:
            pending = observer.load_identity()
        assert pending is not None
        assert pending.api_token is None
        assert pending.profile.display_name == _NAME
        assert str(UUID(pending.profile.id)) == pending.profile.id == data["user_id"]
        public_key = b64decode(data["signing_public_key_b64"], validate=True)
        assert public_key == IdentityService.public_key_bytes(pending)

        if path == _CHALLENGES:
            return _challenge(_FIRST_ID, _NONCE)

        assert path == _REGISTRATIONS
        assert data["display_name"] == _NAME
        assert data["challenge_id"] == str(_FIRST_ID)
        assert data["websocket_url"] == _URL
        fields = (
            b"6200 registration v1",
            str(_FIRST_ID).encode("utf-8"),
            _NONCE,
            pending.profile.id.encode("utf-8"),
            _NAME.encode("utf-8"),
            _URL.encode("utf-8"),
            public_key,
        )
        payload = b"".join(pack(">I", len(field)) + field for field in fields)
        signature = b64decode(data["proof_signature_b64"], validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, payload)
        return _registered(data)

    with _backend(store, handle) as backend:
        assert backend.get_registered_profile() is None
        profile = backend.register(f"  {_NAME}  ")
        assert backend.get_registered_profile() == profile

    assert paths == [_CHALLENGES, _REGISTRATIONS]
    saved = store.load_identity()
    assert saved is not None
    assert saved.profile == profile
    assert saved.api_token == _TOKEN


def test_registered_account_is_restored_after_restart(tmp_path: Path) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == _CHALLENGES:
            return _challenge(_FIRST_ID, _NONCE)
        return _registered(_body(request))

    with closing(ClientStateStore(tmp_path)) as store, _backend(store, handle) as backend:
        profile = backend.register(_NAME)

    with closing(ClientStateStore(tmp_path)) as reopened, _backend(reopened, _no_requests) as backend:
        assert backend.get_registered_profile() == profile
        assert backend.register(f" {_NAME} ") == profile
        with pytest.raises(ValueError, match="does not match"):
            _ = backend.register("Different name")


def test_timeout_then_restart_reuses_identity_and_requests_fresh_challenge(tmp_path: Path) -> None:
    paths: list[str] = []
    challenges: list[dict[str, str]] = []
    submitted_ids: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        data = _body(request)
        paths.append(path)
        if path == _CHALLENGES:
            challenges.append(data)
            if len(challenges) == 1:
                return _challenge(_FIRST_ID, _NONCE)
            return _challenge(_SECOND_ID, b"\xfe" * 32)

        submitted_ids.append(data["challenge_id"])
        if len(submitted_ids) == 1:
            raise httpx.ReadTimeout("Response lost", request=request)
        return _registered(data)

    with closing(ClientStateStore(tmp_path)) as store, _backend(store, handle) as backend:
        with pytest.raises(ApiTransportError) as error:
            _ = backend.register(_NAME)
        assert error.value.timed_out
        assert paths == [_CHALLENGES, _REGISTRATIONS]
        pending = store.load_identity()
        assert pending is not None
        assert pending.api_token is None

    with closing(ClientStateStore(tmp_path)) as reopened, _backend(reopened, handle) as backend:
        assert reopened.load_identity() == pending
        assert backend.get_registered_profile() is None
        assert backend.register(_NAME) == pending.profile
        registered = reopened.load_identity()
        assert registered is not None
        assert registered.signing_private_key == pending.signing_private_key
        assert registered.api_token == _TOKEN

    assert paths == [_CHALLENGES, _REGISTRATIONS] * 2
    assert len(challenges) == 2
    assert challenges[0] == challenges[1]
    assert submitted_ids == [str(_FIRST_ID), str(_SECOND_ID)]


def test_conflict_preserves_pending_identity(store: ClientStateStore) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == _CHALLENGES:
            return _challenge(_FIRST_ID, _NONCE)
        return httpx.Response(409)

    with _backend(store, handle) as backend:
        with pytest.raises(ApiHttpError) as error:
            _ = backend.register(_NAME)
        assert error.value.status_code == 409
        assert backend.get_registered_profile() is None

    pending = store.load_identity()
    assert pending is not None
    assert pending.api_token is None


def test_failed_challenge_keeps_pending_identity_without_submitting_proof(store: ClientStateStore) -> None:
    paths: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(503)

    with _backend(store, handle) as backend:
        with pytest.raises(ApiHttpError) as error:
            _ = backend.register(_NAME)
        assert error.value.status_code == 503
        assert backend.get_registered_profile() is None

    assert paths == [_CHALLENGES]
    pending = store.load_identity()
    assert pending is not None
    assert pending.profile.display_name == _NAME
    assert pending.api_token is None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("user_id", "different-user"),
        ("display_name", "Different name"),
        ("websocket_url", "wss://other.test/chat"),
        ("signing_public_key_b64", "AA=="),
    ],
)
def test_mismatched_registration_leaves_identity_pending(
    store: ClientStateStore, field: str, value: str
) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == _CHALLENGES:
            return _challenge(_FIRST_ID, _NONCE)
        return _registered(_body(request), **{field: value})

    with _backend(store, handle) as backend:
        with pytest.raises(ApiMalformedResponseError) as error:
            _ = backend.register(_NAME)
        assert backend.get_registered_profile() is None

    pending = store.load_identity()
    assert pending is not None
    assert pending.api_token is None
    assert _TOKEN not in str(error.value)


@pytest.mark.parametrize("name", ["   ", "Ryan\x00Martin", "a" * 256])
def test_invalid_display_name_fails_locally(store: ClientStateStore, name: str) -> None:
    with _backend(store, _no_requests) as backend:
        with pytest.raises(ValueError, match="Display name"):
            _ = backend.register(name)
    assert store.load_identity() is None


def test_different_name_preserves_pending_identity(store: ClientStateStore) -> None:
    pending = IdentityService.create_pending_identity(UserProfile("saved-user", _NAME))
    store.save_pending_identity(pending)

    with _backend(store, _no_requests) as backend:
        with pytest.raises(ValueError, match="does not match"):
            _ = backend.register("Different name")
    assert store.load_identity() == pending


def test_failed_pending_write_makes_no_requests(store: ClientStateStore, tmp_path: Path) -> None:
    with closing(sqlite3.connect(tmp_path / "client.sqlite")) as connection, connection:
        _ = connection.execute("""
            CREATE TRIGGER fail_pending_insert BEFORE INSERT ON local_identity
            BEGIN
                SELECT RAISE(FAIL, 'pending write failed');
            END
            """)

    with _backend(store, _no_requests) as backend:
        with pytest.raises(sqlite3.IntegrityError, match="pending write failed"):
            _ = backend.register(_NAME)
    assert store.load_identity() is None


def test_failed_token_write_keeps_identity_pending(store: ClientStateStore, tmp_path: Path) -> None:
    with closing(sqlite3.connect(tmp_path / "client.sqlite")) as connection, connection:
        _ = connection.execute("""
            CREATE TRIGGER fail_token_update AFTER UPDATE OF api_token ON local_identity
            BEGIN
                SELECT RAISE(FAIL, 'token write failed');
            END
            """)

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == _CHALLENGES:
            return _challenge(_FIRST_ID, _NONCE)
        return _registered(_body(request))

    with _backend(store, handle) as backend:
        with pytest.raises(sqlite3.IntegrityError, match="token write failed"):
            _ = backend.register(_NAME)
        assert backend.get_registered_profile() is None

    with closing(ClientStateStore(tmp_path)) as reopened:
        pending = reopened.load_identity()
        assert pending is not None
        assert pending.profile.display_name == _NAME
        assert pending.api_token is None


def test_directory_uses_saved_token_and_excludes_self_by_id(store: ClientStateStore) -> None:
    profile = _register_account(store, "self")
    same_name = UserProfile("z-peer", _NAME)
    other = UserProfile("a-peer", "Alice")
    identity = store.load_identity()
    assert identity is not None
    public_key = b64encode(IdentityService.public_key_bytes(identity)).decode("ascii")

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/api/users"
        assert request.headers["Authorization"] == f"Bearer {_TOKEN}"
        return httpx.Response(200, json=[
            {"user_id": user.id, "display_name": user.display_name, "websocket_url": _URL,
             "signing_public_key_b64": public_key}
            for user in (same_name, profile, other)
        ])

    with _backend(store, handle) as backend:
        assert backend.list_users() == [same_name, other]


@pytest.mark.parametrize("pending", [False, True])
def test_directory_requires_token_before_making_request(store: ClientStateStore, pending: bool) -> None:
    if pending:
        store.save_pending_identity(IdentityService.create_pending_identity(UserProfile("self", _NAME)))
    with _backend(store, _no_requests) as backend:
        with pytest.raises(ValueError, match="Register this client"):
            _ = backend.list_users()


def test_directory_401_preserves_registered_identity(store: ClientStateStore) -> None:
    profile = _register_account(store, "self")
    saved = store.load_identity()

    with _backend(store, lambda _request: httpx.Response(401)) as backend:
        with pytest.raises(ApiHttpError) as error:
            _ = backend.list_users()
        assert error.value.status_code == 401
        assert backend.get_registered_profile() == profile

    assert saved is not None
    assert store.load_identity() == saved


def _register_account(store: ClientStateStore, user_id: str = "founder") -> UserProfile:
    profile = UserProfile(user_id, _NAME)
    store.save_pending_identity(IdentityService.create_pending_identity(profile))

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path == _CHALLENGES:
            return _challenge(_FIRST_ID, _NONCE)
        assert request.url.path == _REGISTRATIONS
        return _registered(_body(request))

    with _backend(store, respond) as backend:
        return backend.register(_NAME)


def _group_response(group: GroupSummary, **overrides: object) -> httpx.Response:
    return httpx.Response(200, json={
        "group_id": group.id, "group_name": group.name, "founder_user_id": group.founder_id,
        "current_epoch": 0, **overrides,
    })


def test_lost_group_response_retries_original_snapshot_and_restores_offline(tmp_path: Path) -> None:
    captured: list[LocalGroup] = []

    def handle(request: httpx.Request) -> httpx.Response:
        with closing(ClientStateStore(tmp_path)) as observer:
            row = observer.load_group(request.url.path.rsplit("/", 1)[-1])
        assert row is not None and row.status == "pending"
        assert _body(request) == {"group_name": "Équipe"}
        assert request.headers["Authorization"] == f"Bearer {_TOKEN}"
        captured.append(row)
        if len(captured) == 1:
            raise httpx.ReadTimeout("Lost response", request=request)
        return _group_response(row.summary)

    with closing(ClientStateStore(tmp_path)) as store, _backend(store, handle) as backend:
        _ = _register_account(store)
        with pytest.raises(ApiTransportError):
            _ = backend.create_group("  Équipe  ")
        pending, = backend.list_pending_groups()
        assert backend.list_groups() == []
        original = backend.restore_group_state(pending.id)

    with closing(ClientStateStore(tmp_path)) as store, _backend(store, handle) as backend:
        assert backend.retry_group_creation(pending.id) == pending
        assert captured[0] == captured[1]
        assert backend.list_pending_groups() == []

    with closing(ClientStateStore(tmp_path)) as store, _backend(store, _no_requests) as backend:
        assert backend.list_groups() == [pending]
        assert backend.retry_group_creation(pending.id) == pending
        restored = backend.restore_group_state(pending.id)
        assert restored.ratchet_tree.get_leaf(0).public_key == original.ratchet_tree.get_leaf(0).public_key
        assert restored.transcript_hash == original.transcript_hash
        assert encode_epoch_zero(restored) == encode_epoch_zero(original) == captured[0].snapshot


@pytest.mark.parametrize("field,value", [
    ("group_id", "wrong-id"), ("group_name", "Wrong title"),
    ("founder_user_id", "wrong-founder"), ("current_epoch", 1),
])
def test_group_registration_mismatch_leaves_pending(store: ClientStateStore, field: str, value: object) -> None:
    profile = _register_account(store)

    def handle(request: httpx.Request) -> httpx.Response:
        group = GroupSummary(request.url.path.rsplit("/", 1)[-1], "Title", profile.id)
        return _group_response(group, **{field: value})

    with _backend(store, handle) as backend:
        with pytest.raises(GroupStateMismatch if field == "current_epoch" else ApiMalformedResponseError):
            _ = backend.create_group("Title")
        assert len(backend.list_pending_groups()) == 1
        assert backend.list_groups() == []


def test_group_retry_validates_saved_metadata_before_http(store: ClientStateStore) -> None:
    _ = _register_account(store)
    with _backend(store, lambda _request: httpx.Response(409)) as backend:
        with pytest.raises(ApiHttpError) as error:
            _ = backend.create_group("Title")
        assert error.value.status_code == 409
        pending, = backend.list_pending_groups()
    saved = store.load_group(pending.id)
    assert saved is not None
    foreign_snapshot = LocalGroup(GroupSummary("other-id", pending.name, pending.founder_id), saved.snapshot)
    store.save_pending_group(foreign_snapshot)
    with _backend(store, _no_requests) as backend:
        with pytest.raises(GroupStateMismatch, match="does not match"):
            _ = backend.retry_group_creation("other-id")
    assert store.load_group(pending.id) == saved


def test_failed_group_confirmation_keeps_pending_snapshot(store: ClientStateStore, tmp_path: Path) -> None:
    profile = _register_account(store)
    with closing(sqlite3.connect(tmp_path / "client.sqlite")) as connection, connection:
        _ = connection.execute("""
            CREATE TRIGGER fail_confirmation AFTER UPDATE ON local_group
            BEGIN SELECT RAISE(FAIL, 'confirmation failed'); END
            """)

    def handle(request: httpx.Request) -> httpx.Response:
        return _group_response(GroupSummary(request.url.path.rsplit("/", 1)[-1], "Title", profile.id))

    with _backend(store, handle) as backend:
        with pytest.raises(sqlite3.IntegrityError, match="confirmation failed"):
            _ = backend.create_group("Title")
        group, = backend.list_pending_groups()
        assert backend.list_groups() == []
        assert backend.restore_group_state(group.id).group_id == group.id


def test_invite_requires_confirmed_owned_group_and_another_user(store: ClientStateStore) -> None:
    profile = _register_account(store)
    store.save_pending_group(LocalGroup(GroupSummary("own", "Title", profile.id), b"snapshot"))
    store.save_pending_group(LocalGroup(GroupSummary("other", "Title", "other-founder"), b"snapshot"))
    store.confirm_group("other", "other-founder")
    with _backend(store, _no_requests) as backend:
        with pytest.raises(ValueError, match="Register this group"):
            _ = backend.invite_user("own", "bob")
        with pytest.raises(ValueError, match="not found for this account"):
            _ = backend.invite_user("other", "bob")
        store.confirm_group("own", profile.id)
        with pytest.raises(ValueError, match="cannot invite yourself"):
            _ = backend.invite_user("own", profile.id)


@pytest.mark.parametrize("mismatch", [None, "group_id", "group_name", "inviter_user_id", "invitee_user_id"])
def test_invitation_uses_saved_token_and_validates_response(store: ClientStateStore, mismatch: str | None) -> None:
    profile = _register_account(store)
    store.save_pending_group(LocalGroup(GroupSummary("own", "Title", profile.id), b"snapshot"))
    store.confirm_group("own", profile.id)

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == f"Bearer {_TOKEN}"
        invitation = {
            "invitation_id": str(_FIRST_ID), "group_id": "own", "group_name": "Title",
            "inviter_user_id": profile.id, "invitee_user_id": "bob", "status": "accepted",
            "created_at": "2026-12-01T12:00:00Z", "expires_at": "2026-12-01T13:00:00Z",
        }
        if request.method == "GET":
            assert request.url.path == "/api/invitations"
            return httpx.Response(200, json=[invitation])
        assert request.url.path == "/api/groups/own/invitations"
        assert _body(request) == {"invitee_user_id": "bob"}
        if mismatch is not None:
            invitation[mismatch] = "wrong"
        return httpx.Response(200, json=invitation)

    with _backend(store, handle) as backend:
        if mismatch is not None:
            with pytest.raises(ApiMalformedResponseError):
                _ = backend.invite_user("own", "bob")
        else:
            sent = backend.invite_user("own", "bob")
            assert sent.status == "accepted"
            assert backend.list_invitations() == [sent]


def _decision_response(invitee: str, status: ServerInvitationStatus = "pending") -> dict[str, str]:
    return {
        "invitation_id": str(_FIRST_ID), "group_id": "group-1", "group_name": "Title",
        "inviter_user_id": "alice", "invitee_user_id": invitee, "status": status,
        "created_at": "2026-12-01T12:00:00Z", "expires_at": "2026-12-01T13:00:00Z",
    }


@pytest.mark.parametrize("accepted_on_server", [False, True])
def test_acceptance_saves_package_and_recovers_after_lost_response(
    tmp_path: Path, accepted_on_server: bool
) -> None:
    submitted: list[dict[str, str]] = []
    server_status: ServerInvitationStatus = "pending"

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal server_status
        assert request.headers["Authorization"] == f"Bearer {_TOKEN}"
        if request.url.path == "/api/invitations":
            assert request.method == "GET"
            return httpx.Response(200, json=[_decision_response("founder", server_status)])
        if request.method == "GET":
            assert request.url.path == f"/api/invitations/{_FIRST_ID}"
            return httpx.Response(200, json=_decision_response("founder", server_status))
        assert request.method == "PUT"
        assert request.url.path == f"/api/invitations/{_FIRST_ID}/decision"
        payload = cast(dict[str, object], loads(request.content))
        assert payload["decision"] == "accept"
        wire = cast(dict[str, str], payload["key_package"])
        with closing(ClientStateStore(tmp_path)) as observer:
            saved = observer.load_invitation_package("founder", _FIRST_ID)
            identity = observer.load_identity()
        assert saved is not None and identity is not None
        public = PublicKeyPackage(
            wire["package_id"], b64decode(wire["credential"]), b64decode(wire["init_public_key"]),
            b64decode(wire["leaf_public_key"]), b64decode(wire["signing_public_key"]), b64decode(wire["signature"]),
        )
        assert public == saved.public_package
        expected = TrustedIdentity(b"founder", IdentityService.public_key_bytes(identity))
        assert KeyPackageService().verify_package(public, expected)
        submitted.append(wire)
        if len(submitted) == 1:
            if accepted_on_server:
                server_status = "accepted"
            raise httpx.ReadTimeout("Response lost", request=request)
        server_status = "claimed"
        return httpx.Response(200, json=_decision_response("founder", server_status))

    with closing(ClientStateStore(tmp_path)) as store, _backend(store, handle) as backend:
        _ = _register_account(store)
        with pytest.raises(ApiTransportError):
            _ = backend.respond_to_invitation(_FIRST_ID, "accept")
        assert len(submitted) == 1
        original = backend.load_private_key_package(submitted[0]["package_id"])
        assert original is not None

    with closing(ClientStateStore(tmp_path)) as store, _backend(store, handle) as backend:
        invitation, = backend.list_invitations()
        if accepted_on_server:
            assert invitation.status == "accepted"
            assert len(submitted) == 1
        else:
            assert invitation.status == "pending"
            assert backend.respond_to_invitation(_FIRST_ID, "accept").status == "claimed"
            assert submitted[1] == submitted[0]
        restored = backend.load_private_key_package(original.package_id)
        assert restored is not None
        assert restored.init_private_key.private_bytes_raw() == original.init_private_key.private_bytes_raw()
        assert restored.leaf_private_key.private_bytes_raw() == original.leaf_private_key.private_bytes_raw()
        assert backend.list_groups() == []


def test_failed_local_save_never_sends_decision_request(store: ClientStateStore, tmp_path: Path) -> None:
    profile = _register_account(store)
    with closing(sqlite3.connect(tmp_path / "client.sqlite")) as connection, connection:
        _ = connection.execute("""
            CREATE TRIGGER fail_package_save AFTER INSERT ON local_invitation_package
            BEGIN SELECT RAISE(FAIL, 'package write failed'); END
            """)

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        return httpx.Response(200, json=_decision_response(profile.id))

    with _backend(store, handle) as backend:
        with pytest.raises(sqlite3.IntegrityError, match="package write failed"):
            _ = backend.respond_to_invitation(_FIRST_ID, "accept")
    assert store.load_invitation_package(profile.id, _FIRST_ID) is None


def test_decline_creates_no_package_and_is_idempotent(store: ClientStateStore) -> None:
    profile = _register_account(store)
    current: ServerInvitationStatus = "pending"

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal current
        if request.method == "PUT":
            assert _body(request) == {"decision": "decline"}
            current = "declined"
        return httpx.Response(200, json=_decision_response(profile.id, current))

    with _backend(store, handle) as backend:
        assert backend.respond_to_invitation(_FIRST_ID, "decline").status == "declined"
        assert backend.respond_to_invitation(_FIRST_ID, "decline").status == "declined"
    assert store.load_invitation_package(profile.id, _FIRST_ID) is None


def test_outgoing_invitation_cannot_be_decided(store: ClientStateStore) -> None:
    profile = _register_account(store)

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        return httpx.Response(200, json=_decision_response("another-user"))

    with _backend(store, handle) as backend:
        with pytest.raises(ValueError, match="Only the invitee"):
            _ = backend.respond_to_invitation(_FIRST_ID, "accept")
    assert store.load_invitation_package(profile.id, _FIRST_ID) is None


@contextmanager
def _startup_worker(
    state_dir: Path, handler: Callable[[httpx.Request], httpx.Response], name: str,
) -> Generator[SignupWorker, None, None]:
    @contextmanager
    def open_backend() -> Generator[ClientBackend, None, None]:
        with closing(ClientStateStore(state_dir)) as store, _backend(store, handler) as backend:
            yield backend

    worker = SignupWorker(open_backend, display_name=name)
    try:
        yield worker
    finally:
        worker.close()
        worker.join()


def test_configured_startup_registers_once_and_restores_from_volume(tmp_path: Path) -> None:
    requests: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.path)
        if request.url.path == _CHALLENGES:
            return _challenge(_FIRST_ID, _NONCE)
        assert _body(request)["display_name"] == "Alice"
        return _registered(_body(request))

    with _startup_worker(tmp_path, handle, "Alice") as worker:
        initial = worker.results.get(timeout=3)
        assert isinstance(initial, SignupResult)
        profile = initial.profile
        assert profile is not None and profile.display_name == "Alice"
    assert requests == [_CHALLENGES, _REGISTRATIONS]

    with _startup_worker(tmp_path, _no_requests, "Different name") as worker:
        restored = worker.results.get(timeout=3)
        assert isinstance(restored, SignupResult) and restored.profile == profile


def test_configured_startup_reuses_pending_identity_and_offers_manual_retry(tmp_path: Path) -> None:
    pending = IdentityService().create_pending_identity(UserProfile(str(_FIRST_ID), "Bob"))
    with closing(ClientStateStore(tmp_path)) as store:
        store.save_pending_identity(pending)

    def unavailable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Offline", request=request)

    with _startup_worker(tmp_path, unavailable, "New configured name") as worker:
        rendered: list[SignupState] = []
        controller = SignupController(worker, rendered.append)
        result = worker.results.get(timeout=3)
        assert isinstance(result, SignupResult)
        worker.results.put(result)
        controller.poll()
        assert rendered[-1].can_submit and rendered[-1].suggested_name == "Bob"
        assert "connect" in rendered[-1].status

    def handle(request: httpx.Request) -> httpx.Response:
        data = _body(request)
        assert data["user_id"] == pending.profile.id
        assert b64decode(data["signing_public_key_b64"]) == IdentityService.public_key_bytes(pending)
        if request.url.path == _CHALLENGES:
            return _challenge(_SECOND_ID, _NONCE)
        assert data["display_name"] == pending.profile.display_name
        return _registered(data)

    with _startup_worker(tmp_path, handle, "New configured name") as worker:
        resumed = worker.results.get(timeout=3)
        assert isinstance(resumed, SignupResult) and resumed.profile == pending.profile
