"""SQLite persistence for client accounts, groups, and invitation packages."""

import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from json import dumps, loads
from pathlib import Path
from typing import cast
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from Security.models.key_models.key_package import PrivateKeyPackage, PublicKeyPackage

from Security.models.key_models.protocols.application_message import ApplicationMessage
from ..models.messaging.chat import ChatEntry
from ..membership.membership_codec import decode_publication, encode_publication
from ..models.groups.membership import AppliedMembership, StagedMembership
from ..models.groups.group_summary import GroupSummary
from ..models.groups.local_group import GroupStatus, LocalGroup
from ..models.accounts.local_identity import LocalIdentity
from ..models.invitations.local_invitation_package import LocalInvitationPackage
from ..models.accounts.user_profile import UserProfile


class ClientStateStore:
    """Own the SQLite connection for one client state directory."""

    def __init__(self, state_dir: Path) -> None:
        state_dir.mkdir(parents=True, exist_ok=True)
        self._connection: sqlite3.Connection = sqlite3.connect(state_dir / "client.sqlite")
        try:
            self._initialize_schema()
        except BaseException:
            self.close()
            raise

    def _initialize_schema(self) -> None:
        with self._connection:
            _ = self._connection.execute("BEGIN IMMEDIATE")
            row = cast(tuple[int], self._connection.execute("PRAGMA user_version").fetchone())
            version = row[0]
            if version == 6:
                return
            if version not in (0, 1, 2, 3, 4, 5):
                raise RuntimeError(f"Unsupported client database schema version: {version}")
            if version == 0:
                _ = self._connection.execute("""
                    CREATE TABLE local_identity (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        user_id TEXT NOT NULL,
                        display_name TEXT NOT NULL,
                        signing_private_key BLOB NOT NULL,
                        api_token TEXT
                    )
                    """)
            if version < 2:
                _ = self._connection.execute("""
                    CREATE TABLE local_group (
                        group_id TEXT PRIMARY KEY NOT NULL,
                        title TEXT NOT NULL,
                        founder_id TEXT NOT NULL,
                        snapshot BLOB NOT NULL,
                        status TEXT NOT NULL CHECK (status IN ('pending', 'confirmed'))
                    )
                    """)
            if version < 3:
                _ = self._connection.execute("""
                    CREATE TABLE local_invitation_package (
                        user_id TEXT NOT NULL,
                        invitation_id TEXT NOT NULL,
                        package_id TEXT NOT NULL UNIQUE,
                        credential BLOB NOT NULL,
                        init_public_key BLOB NOT NULL,
                        leaf_public_key BLOB NOT NULL,
                        signing_public_key BLOB NOT NULL,
                        signature BLOB NOT NULL,
                        init_private_key BLOB NOT NULL,
                        leaf_private_key BLOB NOT NULL,
                        PRIMARY KEY (user_id, invitation_id)
                    )
                    """)
            if version < 4:
                _ = self._connection.execute("""
                    CREATE TABLE applied_membership (
                        group_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, epoch INTEGER NOT NULL,
                        roster TEXT NOT NULL, active INTEGER NOT NULL CHECK (active IN (0, 1))
                    )
                    """)
                _ = self._connection.execute("""
                    CREATE TABLE staged_membership (
                        group_id TEXT PRIMARY KEY, publication BLOB NOT NULL, snapshot BLOB NOT NULL
                    )
                    """)
                _ = self._connection.execute("""
                    CREATE TABLE applied_membership_delivery (delivery_id TEXT PRIMARY KEY)
                    """)
            if version < 5:
                _ = self._connection.execute("""CREATE TABLE chat_epoch (
                    gid TEXT, epoch INTEGER, snapshot BLOB NOT NULL, PRIMARY KEY(gid,epoch))""")
                _ = self._connection.execute("""CREATE TABLE chat_entry (
                    gid TEXT, mid TEXT, epoch INTEGER NOT NULL, sender TEXT NOT NULL, body TEXT NOT NULL,
                    metadata BLOB NOT NULL, ciphertext BLOB NOT NULL, idx INTEGER, PRIMARY KEY(gid,mid),
                    UNIQUE(gid,idx))""")
                _ = self._connection.execute("CREATE UNIQUE INDEX pending_chat ON chat_entry(gid) WHERE idx IS NULL")
            _ = self._connection.execute("ALTER TABLE chat_entry ADD COLUMN replaces TEXT")
            _ = self._connection.execute("DROP INDEX pending_chat")
            _ = self._connection.execute("CREATE UNIQUE INDEX chat_replacement ON chat_entry(gid,replaces)")
            _ = self._connection.execute("PRAGMA user_version = 6")

    def load_identity(self) -> LocalIdentity | None:
        cursor = self._connection.execute("""
            SELECT user_id, display_name, signing_private_key, api_token
            FROM local_identity
            WHERE id = 1
            """)
        row = cast(tuple[object, object, object, object] | None, cursor.fetchone())
        if row is None:
            return None

        user_id, display_name, signing_private_key, api_token = row
        if (
            not isinstance(user_id, str)
            or not isinstance(display_name, str)
            or not isinstance(signing_private_key, bytes)
            or (api_token is not None and not isinstance(api_token, str))
        ):
            raise RuntimeError("Invalid local identity stored in the client database.")
        return LocalIdentity(UserProfile(user_id, display_name), signing_private_key, api_token)

    @contextmanager
    def read_transaction(self) -> Generator[None, None, None]:
        """Keep related reads on the same SQLite snapshot."""
        with self._connection:
            _ = self._connection.execute("BEGIN")
            yield

    def save_pending_identity(self, identity: LocalIdentity) -> None:
        if identity.api_token is not None:
            raise ValueError("A pending identity must have no API token.")

        with self._connection:
            _ = self._connection.execute("BEGIN IMMEDIATE")
            saved = self.load_identity()
            if saved is not None:
                if saved.profile != identity.profile or saved.signing_private_key != identity.signing_private_key:
                    raise ValueError("This client database already contains a different identity.")
                return

            _ = self._connection.execute(
                """
                INSERT INTO local_identity (id, user_id, display_name, signing_private_key)
                VALUES (1, ?, ?, ?)
                """,
                (identity.profile.id, identity.profile.display_name, identity.signing_private_key),
            )

    def save_registered_identity(self, user_id: str, api_token: str) -> None:
        if not api_token.strip():
            raise ValueError("The API token must be nonblank.")

        with self._connection:
            _ = self._connection.execute("BEGIN IMMEDIATE")
            saved = self.load_identity()
            if saved is None:
                raise ValueError("Save a pending identity before registration.")
            if saved.profile.id != user_id:
                raise ValueError("The user ID does not match the saved identity.")
            if saved.api_token is not None:
                if saved.api_token != api_token:
                    raise ValueError("The saved identity already has a different API token.")
                return

            _ = self._connection.execute(
                "UPDATE local_identity SET api_token = ? WHERE id = 1",
                (api_token,),
            )

    def save_pending_group(self, group: LocalGroup) -> None:
        if group.status != "pending":
            raise ValueError("A new local group must be pending.")
        with self._connection:
            _ = self._connection.execute(
                """
                INSERT INTO local_group (group_id, title, founder_id, snapshot, status)
                VALUES (?, ?, ?, ?, 'pending')
                """,
                (group.summary.id, group.summary.name, group.summary.founder_id, group.snapshot),
            )

    def load_group(self, group_id: str) -> LocalGroup | None:
        cursor = self._connection.execute(
            "SELECT group_id, title, founder_id, snapshot, status FROM local_group WHERE group_id = ?",
            (group_id,),
        )
        row = cast(tuple[object, object, object, object, object] | None, cursor.fetchone())
        if row is None:
            return None
        saved_id, title, founder_id, snapshot, status = row
        if (
            not isinstance(saved_id, str) or not isinstance(title, str)
            or not isinstance(founder_id, str) or not isinstance(snapshot, bytes)
            or status not in ("pending", "confirmed")
        ):
            raise RuntimeError("Invalid group record in the client database.")
        return LocalGroup(GroupSummary(saved_id, title, founder_id), snapshot, status)

    def list_groups(self, founder_id: str, *, status: GroupStatus = "confirmed") -> list[GroupSummary]:
        cursor = self._connection.execute(
            """
            SELECT group_id, title, founder_id FROM local_group
            WHERE status = ? AND (
                founder_id = ? OR EXISTS (
                    SELECT 1 FROM applied_membership a WHERE a.group_id = local_group.group_id AND a.user_id = ? AND a.active = 1
                )
            )
            ORDER BY title, group_id
            """,
            (status, founder_id, founder_id),
        )
        rows = cast(list[tuple[str, str, str]], cursor.fetchall())
        return [GroupSummary(group_id, title, owner) for group_id, title, owner in rows]

    def confirm_group(self, group_id: str, founder_id: str) -> None:
        with self._connection:
            cursor = self._connection.execute(
                "UPDATE local_group SET status = 'confirmed' WHERE group_id = ? AND founder_id = ?",
                (group_id, founder_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("The local group was not found for this account.")

    def save_invitation_package(self, record: LocalInvitationPackage) -> LocalInvitationPackage:
        """Persist the first package saved for the invitation and return the stored record."""
        public, private = record.public_package, record.private_package
        if (
            public.package_id != private.package_id
            or public.init_public_key != private.init_private_key.public_key().public_bytes_raw()
            or public.leaf_public_key != private.leaf_private_key.public_key().public_bytes_raw()
        ):
            raise ValueError("The invitation package keys do not match.")
        with self._connection:
            _ = self._connection.execute(
                """
                INSERT INTO local_invitation_package (
                    user_id, invitation_id, package_id, credential, init_public_key, leaf_public_key,
                    signing_public_key, signature, init_private_key, leaf_private_key
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, invitation_id) DO NOTHING
                """,
                (
                    record.user_id, str(record.invitation_id), public.package_id, public.credential,
                    public.init_public_key, public.leaf_public_key, public.signing_public_key, public.signature,
                    private.init_private_key.private_bytes_raw(), private.leaf_private_key.private_bytes_raw(),
                ),
            )
            saved = self.load_invitation_package(record.user_id, record.invitation_id)
            if saved is None:
                raise RuntimeError("The invitation package was not saved.")
            return saved

    def load_invitation_package(self, user_id: str, invitation_id: UUID) -> LocalInvitationPackage | None:
        cursor = self._connection.execute(
            """
            SELECT user_id, invitation_id, package_id, credential, init_public_key, leaf_public_key,
                   signing_public_key, signature, init_private_key, leaf_private_key
            FROM local_invitation_package WHERE user_id = ? AND invitation_id = ?
            """,
            (user_id, str(invitation_id)),
        )
        return self._read_invitation_package(cursor)

    def load_private_key_package(self, user_id: str, package_id: str) -> PrivateKeyPackage | None:
        cursor = self._connection.execute(
            """
            SELECT user_id, invitation_id, package_id, credential, init_public_key, leaf_public_key,
                   signing_public_key, signature, init_private_key, leaf_private_key
            FROM local_invitation_package WHERE user_id = ? AND package_id = ?
            """,
            (user_id, package_id),
        )
        record = self._read_invitation_package(cursor)
        return record.private_package if record is not None else None

    @staticmethod
    def _read_invitation_package(cursor: sqlite3.Cursor) -> LocalInvitationPackage | None:
        row = cast(object, cursor.fetchone())
        match row:
            case None:
                return None
            case (
                str() as owner, str() as invitation_id, str() as package_id, bytes() as credential,
                bytes() as init_public, bytes() as leaf_public, bytes() as signing_public, bytes() as signature,
                bytes() as init_private, bytes() as leaf_private,
            ):
                try:
                    private = PrivateKeyPackage(
                        package_id, X25519PrivateKey.from_private_bytes(init_private),
                        X25519PrivateKey.from_private_bytes(leaf_private),
                    )
                    public = PublicKeyPackage(package_id, credential, init_public, leaf_public, signing_public, signature)
                    if (
                        private.init_private_key.public_key().public_bytes_raw() == init_public
                        and private.leaf_private_key.public_key().public_bytes_raw() == leaf_public
                    ):
                        return LocalInvitationPackage(owner, UUID(invitation_id), public, private)
                except ValueError:
                    pass
            case _:
                pass
        raise RuntimeError("Invalid invitation package in the client database.")

    def load_membership(self, group_id: str) -> AppliedMembership | None:
        row = cast(tuple[int, str, int] | None, self._connection.execute(
            "SELECT epoch, roster, active FROM applied_membership WHERE group_id = ?", (group_id,)
        ).fetchone())
        if row is None:
            return None
        epoch, roster, active = row
        return AppliedMembership(epoch, tuple(cast(list[str | None], loads(roster))), bool(active))

    def load_staged_membership(self, group_id: str) -> StagedMembership | None:
        row = cast(tuple[bytes, bytes] | None, self._connection.execute(
            "SELECT publication, snapshot FROM staged_membership WHERE group_id = ?", (group_id,)
        ).fetchone())
        return StagedMembership(decode_publication(row[0]), row[1]) if row is not None else None

    def list_staged_memberships(self) -> list[StagedMembership]:
        rows = cast(list[tuple[bytes, bytes]], self._connection.execute(
            "SELECT publication, snapshot FROM staged_membership ORDER BY group_id"
        ).fetchall())
        return [StagedMembership(decode_publication(publication), snapshot) for publication, snapshot in rows]

    def stage_membership(self, operation: StagedMembership) -> None:
        publication = operation.publication
        with self._connection:
            _ = self._connection.execute("BEGIN IMMEDIATE")
            applied = self.load_membership(publication.group_id)
            if (applied.epoch if applied is not None else 0) != publication.epoch - 1:
                raise ValueError("Local group advanced before membership could be staged.")
            _ = self._connection.execute(
                "INSERT INTO staged_membership (group_id, publication, snapshot) VALUES (?, ?, ?)",
                (publication.group_id, encode_publication(publication), operation.snapshot),
            )

    def membership_delivery_applied(self, delivery_id: UUID) -> bool:
        return self._connection.execute(
            "SELECT 1 FROM applied_membership_delivery WHERE delivery_id = ?", (str(delivery_id),)
        ).fetchone() is not None

    def apply_membership(
        self, group: LocalGroup, membership: AppliedMembership, user_id: str, *,
        previous_epoch: int | None, delivery_id: UUID | None = None, finish_stage: bool = False,
    ) -> bool:
        group_id = group.summary.id
        with self._connection:
            _ = self._connection.execute("BEGIN IMMEDIATE")
            if delivery_id is not None and self.membership_delivery_applied(delivery_id):
                return False
            existing = self.load_group(group_id)
            applied = self.load_membership(group_id)
            actual_epoch = applied.epoch if applied else 0 if existing else None
            if existing is not None and existing.summary != group.summary:
                raise ValueError("Local group metadata does not match membership.")
            if actual_epoch != previous_epoch:
                raise ValueError("Local group changed before membership could be saved.")
            _ = self._connection.execute(
                """
                INSERT INTO local_group (group_id, title, founder_id, snapshot, status)
                VALUES (?, ?, ?, ?, 'confirmed')
                ON CONFLICT(group_id) DO UPDATE SET snapshot = excluded.snapshot, status = 'confirmed'
                """,
                (group_id, group.summary.name, group.summary.founder_id, group.snapshot),
            )
            _ = self._connection.execute(
                """
                INSERT INTO applied_membership (group_id, user_id, epoch, roster, active) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(group_id) DO UPDATE SET epoch = excluded.epoch, roster = excluded.roster, active = excluded.active
                """,
                (group_id, user_id, membership.epoch, dumps(membership.roster), membership.active),
            )
            # Retire previous secrets when the replacement state is committed.
            _ = self._connection.execute("DELETE FROM chat_epoch WHERE gid=? AND epoch<?",
                                         (group_id, membership.epoch))
            if delivery_id is not None:
                _ = self._connection.execute(
                    "INSERT INTO applied_membership_delivery VALUES (?)", (str(delivery_id),)
                )
            if finish_stage:
                _ = self._connection.execute("DELETE FROM staged_membership WHERE group_id = ?", (group_id,))
        return True

    def chat_snapshot(self, gid: str, epoch: int) -> bytes | None:
        row = cast(tuple[bytes] | None, self._connection.execute(
            "SELECT snapshot FROM chat_epoch WHERE gid=? AND epoch=?", (gid, epoch)).fetchone())
        return row[0] if row else None

    def chat_entries(self, gid: str, *, include_replaced: bool = False) -> list[ChatEntry]:
        rows = cast(list[tuple[str, int, str, str, bytes, bytes, int | None, str | None]], self._connection.execute(
            """SELECT mid,epoch,sender,body,metadata,ciphertext,idx,replaces FROM chat_entry AS entry
               WHERE gid=? AND (? OR NOT EXISTS (
                   SELECT 1 FROM chat_entry AS successor WHERE successor.gid=entry.gid AND successor.replaces=entry.mid
               )) ORDER BY idx IS NULL,idx""",
            (gid, include_replaced)).fetchall())
        return [ChatEntry(UUID(mid), ApplicationMessage(gid, epoch, metadata, ciphertext), sender, body, idx,
                          UUID(replaces) if replaces else None)
                for mid, epoch, sender, body, metadata, ciphertext, idx, replaces in rows]

    def save_chat(self, entry: ChatEntry, before: bytes | None, after: bytes) -> None:
        packet = entry.packet
        gid = packet.group_id
        with self._connection:
            _ = self._connection.execute("BEGIN IMMEDIATE")
            if self.chat_snapshot(gid, packet.epoch) != before:
                raise ValueError("Chat advanced in another window. Sync and retry.")
            membership = self.load_membership(gid)
            applied_epoch = membership.epoch if membership else 0
            if applied_epoch != packet.epoch or (membership and not membership.active):
                raise ValueError("Group membership advanced. Sync and retry.")
            if entry.index is None:
                pending = [item for item in self.chat_entries(gid) if item.index is None]
                if entry.replaces is None:
                    if pending:
                        raise ValueError("Retry the pending message before sending another.")
                elif (len(pending) != 1 or pending[0].id != entry.replaces
                      or pending[0].packet.epoch >= packet.epoch):
                    raise ValueError("The pending message changed before recovery.")
            _ = self._connection.execute("INSERT INTO chat_entry VALUES(?,?,?,?,?,?,?,?,?)",
                (gid, str(entry.id), packet.epoch, entry.sender, entry.body, packet.encrypted_sender_data,
                 packet.ciphertext, entry.index, str(entry.replaces) if entry.replaces else None))
            _ = self._connection.execute("INSERT OR REPLACE INTO chat_epoch VALUES(?,?,?)", (gid,packet.epoch,after))

    def confirm_chat(self, entry: ChatEntry, index: int) -> bool:
        envelope = (entry.packet.group_id, str(entry.id), entry.packet.epoch,
                    entry.packet.encrypted_sender_data, entry.packet.ciphertext)
        with self._connection:
            changed = self._connection.execute(
                """UPDATE chat_entry SET idx=? WHERE gid=? AND mid=? AND epoch=?
                   AND metadata=? AND ciphertext=? AND idx IS NULL""", (index, *envelope))
            if changed.rowcount == 1:
                return True
            if self._connection.execute(
                """SELECT 1 FROM chat_entry WHERE gid=? AND mid=? AND epoch=?
                   AND metadata=? AND ciphertext=? AND idx=?""", (*envelope, index)).fetchone() is None:
                raise ValueError("The archived message differs from the saved envelope.")
            return False

    def close(self) -> None:
        self._connection.close()
