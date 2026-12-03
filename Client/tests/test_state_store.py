import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest

from Client.models.groups.group_summary import GroupSummary
from Client.models.groups.local_group import LocalGroup
from Client.models.accounts.local_identity import LocalIdentity
from Client.models.invitations.local_invitation_package import LocalInvitationPackage
from Client.models.accounts.user_profile import UserProfile
from Client.storage.state_store import ClientStateStore
from Security.models.user import User
from Security.services.group_services.key_services.key_package_service import KeyPackageService


@pytest.fixture
def identity() -> LocalIdentity:
    return LocalIdentity(UserProfile("user-1", "Ryan O'Connor"), b"\x00\xffprivate-key\x00")


def test_creates_database_and_schema_in_new_directory(tmp_path: Path) -> None:
    state_dir = tmp_path / "client-state"
    with closing(ClientStateStore(state_dir)) as store:
        assert store.load_identity() is None

    database = state_dir / "client.sqlite"
    assert database.is_file()
    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (6,)


def test_pending_identity_survives_reopen(tmp_path: Path, identity: LocalIdentity) -> None:
    with closing(ClientStateStore(tmp_path)) as store:
        store.save_pending_identity(identity)
        store.save_pending_identity(identity)

    with closing(ClientStateStore(tmp_path)) as reopened:
        saved = reopened.load_identity()
        assert saved is not None
        assert saved.profile == identity.profile
        assert saved.signing_private_key == identity.signing_private_key
        assert saved.api_token is None


def test_registered_identity_survives_reopen_and_retries(tmp_path: Path, identity: LocalIdentity) -> None:
    token = "issued-token"
    expected = replace(identity, api_token=token)
    with closing(ClientStateStore(tmp_path)) as store:
        store.save_pending_identity(identity)
        store.save_registered_identity(identity.profile.id, token)

    with closing(ClientStateStore(tmp_path)) as reopened:
        assert reopened.load_identity() == expected
        reopened.save_pending_identity(identity)
        reopened.save_registered_identity(identity.profile.id, token)
        assert reopened.load_identity() == expected

    with closing(ClientStateStore(tmp_path)) as reopened:
        assert reopened.load_identity() == expected


def test_conflicting_writes_preserve_saved_identity(tmp_path: Path, identity: LocalIdentity) -> None:
    token = "issued-token"
    expected = replace(identity, api_token=token)
    with closing(ClientStateStore(tmp_path)) as store:
        store.save_pending_identity(identity)
        store.save_registered_identity(identity.profile.id, token)

        for different in (
            replace(identity, profile=UserProfile("other-user", identity.profile.display_name)),
            replace(identity, profile=UserProfile(identity.profile.id, "Different name")),
            replace(identity, signing_private_key=b"different-key"),
        ):
            with pytest.raises(ValueError, match="different identity"):
                store.save_pending_identity(different)
            assert store.load_identity() == expected

        with pytest.raises(ValueError, match="user ID does not match"):
            store.save_registered_identity("other-user", token)
        assert store.load_identity() == expected
        with pytest.raises(ValueError, match="different API token"):
            store.save_registered_identity(identity.profile.id, "replacement-token")
        assert store.load_identity() == expected

    with closing(ClientStateStore(tmp_path)) as reopened:
        assert reopened.load_identity() == expected


def test_registration_and_pending_save_require_valid_state(tmp_path: Path, identity: LocalIdentity) -> None:
    with closing(ClientStateStore(tmp_path)) as store:
        with pytest.raises(ValueError, match="Save a pending identity"):
            store.save_registered_identity(identity.profile.id, "issued-token")
        with pytest.raises(ValueError, match="must have no API token"):
            store.save_pending_identity(replace(identity, api_token="issued-token"))
        assert store.load_identity() is None

        store.save_pending_identity(identity)
        with pytest.raises(ValueError, match="nonblank"):
            store.save_registered_identity(identity.profile.id, " \t")
        assert store.load_identity() == identity


def test_failed_sqlite_write_rolls_back(tmp_path: Path, identity: LocalIdentity) -> None:
    with closing(ClientStateStore(tmp_path)) as store:
        store.save_pending_identity(identity)
        with closing(sqlite3.connect(tmp_path / "client.sqlite")) as connection, connection:
            _ = connection.execute("""
                CREATE TRIGGER fail_registration AFTER UPDATE ON local_identity
                BEGIN
                    SELECT RAISE(FAIL, 'simulated write failure');
                END
                """)

        with pytest.raises(sqlite3.IntegrityError, match="simulated write failure"):
            store.save_registered_identity(identity.profile.id, "issued-token")
        assert store.load_identity() == identity

    with closing(ClientStateStore(tmp_path)) as reopened:
        assert reopened.load_identity() == identity


def test_unsupported_schema_version_is_rejected(tmp_path: Path, identity: LocalIdentity) -> None:
    with closing(ClientStateStore(tmp_path)) as store:
        store.save_pending_identity(identity)

    database = tmp_path / "client.sqlite"
    with closing(sqlite3.connect(database)) as connection, connection:
        _ = connection.execute("PRAGMA user_version = 7")

    with pytest.raises(RuntimeError, match="Unsupported client database schema version: 7"):
        with closing(ClientStateStore(tmp_path)):
            pytest.fail("An unsupported database opened successfully.")

    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (7,)
        assert connection.execute("SELECT user_id FROM local_identity").fetchone() == (identity.profile.id,)


def test_local_identity_repr_excludes_credentials(identity: LocalIdentity) -> None:
    registered = replace(identity, api_token="issued-token")
    assert "private-key" not in repr(registered)
    assert "issued-token" not in repr(registered)


def test_v1_migration_preserves_account_and_groups_survive_reopen(tmp_path: Path, identity: LocalIdentity) -> None:
    registered = replace(identity, api_token="issued-token")
    with closing(sqlite3.connect(tmp_path / "client.sqlite")) as connection, connection:
        _ = connection.execute("""
            CREATE TABLE local_identity (
                id INTEGER PRIMARY KEY CHECK (id = 1), user_id TEXT NOT NULL,
                display_name TEXT NOT NULL, signing_private_key BLOB NOT NULL, api_token TEXT
            )
            """)
        _ = connection.execute(
            "INSERT INTO local_identity VALUES (1, ?, ?, ?, ?)",
            (identity.profile.id, identity.profile.display_name, identity.signing_private_key, registered.api_token),
        )
        _ = connection.execute("PRAGMA user_version = 1")

    pending = LocalGroup(GroupSummary("pending-id", "Pending", identity.profile.id), b"private-snapshot")
    confirmed = LocalGroup(GroupSummary("confirmed-id", "Confirmed", identity.profile.id), b"other-snapshot")
    with closing(ClientStateStore(tmp_path)) as store:
        assert store.load_identity() == registered
        store.save_pending_group(pending)
        store.save_pending_group(confirmed)
        store.confirm_group(confirmed.summary.id, identity.profile.id)

    with closing(ClientStateStore(tmp_path)) as store:
        assert store.load_identity() == registered
        assert store.load_group(pending.summary.id) == pending
        assert store.load_group(confirmed.summary.id) == replace(confirmed, status="confirmed")
        assert store.list_groups(identity.profile.id) == [confirmed.summary]
        assert store.list_groups(identity.profile.id, status="pending") == [pending.summary]
        assert store.list_groups("other-account") == []
        assert "private-snapshot" not in repr(pending)


def test_v2_migration_preserves_groups_and_packages_survive_reopen(
    tmp_path: Path, identity: LocalIdentity
) -> None:
    group = LocalGroup(GroupSummary("id", "Title", identity.profile.id), b"snapshot")
    with closing(ClientStateStore(tmp_path)) as store:
        store.save_pending_identity(identity)
        store.save_registered_identity(identity.profile.id, "saved-token")
        store.save_pending_group(group)
        store.confirm_group(group.summary.id, identity.profile.id)
    # Recreate the v2 layout while keeping its existing identity and group rows.
    with closing(sqlite3.connect(tmp_path / "client.sqlite")) as connection, connection:
        _ = connection.execute("DROP TABLE local_invitation_package")
        _ = connection.execute("DROP TABLE applied_membership")
        _ = connection.execute("DROP TABLE chat_epoch")
        _ = connection.execute("DROP TABLE chat_entry")
        _ = connection.execute("DROP TABLE staged_membership")
        _ = connection.execute("DROP TABLE applied_membership_delivery")
        _ = connection.execute("PRAGMA user_version = 2")

    user = User(identity.profile.id, identity.profile.display_name)
    service = KeyPackageService()
    public, replacement = service.generate_packages(user, user.user_id.encode(), 2)
    private = user.private_packages[public.package_id]
    invitation_id = UUID(int=1)
    record = LocalInvitationPackage(user.user_id, invitation_id, public, private)

    with closing(ClientStateStore(tmp_path)) as store:
        assert store.load_identity() == replace(identity, api_token="saved-token")
        assert store.load_group(group.summary.id) == replace(group, status="confirmed")
        assert store.save_invitation_package(record).public_package == public
        alternate = replace(record, public_package=replacement, private_package=user.private_packages[replacement.package_id])
        assert store.save_invitation_package(alternate).public_package == public

    with closing(ClientStateStore(tmp_path)) as store:
        restored = store.load_invitation_package(user.user_id, invitation_id)
        assert restored is not None
        assert restored.public_package == public
        restored_private = store.load_private_key_package(user.user_id, public.package_id)
        assert restored_private is not None
        assert restored_private.package_id == public.package_id
        assert restored_private.init_private_key.private_bytes_raw() == private.init_private_key.private_bytes_raw()
        assert restored_private.leaf_private_key.private_bytes_raw() == private.leaf_private_key.private_bytes_raw()
        assert store.load_private_key_package("other-user", public.package_id) is None
        assert "private_package" not in repr(restored)
