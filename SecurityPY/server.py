"""Public security operations for the chat server."""

from hashlib import sha256

from cryptography.exceptions import InvalidSignature

from .models.group_models.group_policy import GroupPolicy
from .models.key_models.key_package import PublicKeyPackage
from .models.key_models.protocols.commit import SignedCommit
from ._services.group_services.group_service_helpers.commit_codec import (
    _genesis_transcript_hash, encode_commit_context, verify_commit_signature,
)
from ._services.group_services.key_services.key_package_service import TrustedIdentity, _verify_package

__all__ = ["ServerSecurity"]


class ServerSecurity:
    """Verify protocol objects against identities trusted by the server."""

    @staticmethod
    def verify_key_package(
        package: PublicKeyPackage, *, expected_user_id: str, expected_signing_key: bytes,
    ) -> bool:
        """Verify the signed package against the user's UTF-8 ID and pinned Ed25519 public key."""
        expected = TrustedIdentity(expected_user_id.encode("utf-8"), expected_signing_key)
        return _verify_package(package, expected)

    @staticmethod
    def genesis_transcript_hash(
        group_id: str, title: str, leaf_public_key: bytes, signing_public_key: bytes, *, policy: GroupPolicy,
    ) -> bytes:
        if len(leaf_public_key) != 32 or len(signing_public_key) != 32:
            raise ValueError("Genesis leaf and signing keys must be 32 bytes.")
        return _genesis_transcript_hash(group_id, title, leaf_public_key, signing_public_key, policy)

    @staticmethod
    def verify_commit(
        commit: SignedCommit, *, policy: GroupPolicy, transcript_hash: bytes, expected_signing_key: bytes,
    ) -> bytes | None:
        """Verify the Commit signature and policy and return the next transcript hash if valid."""
        if len(transcript_hash) != 32:
            return None
        try:
            context = encode_commit_context(commit.group_id, commit.epoch, transcript_hash, policy)
            body = verify_commit_signature(context, commit, expected_signing_key, policy)
        except (ValueError, InvalidSignature):
            return None
        return sha256(body + commit.confirmation_tag).digest()
