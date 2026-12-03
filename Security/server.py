"""Public security operations for the chat server."""

from .models.key_models.key_package import PublicKeyPackage
from .services.group_services.key_services.key_package_service import KeyPackageService, TrustedIdentity

__all__ = ["ServerSecurity"]


class ServerSecurity:
    """Verify protocol objects against identities trusted by the server."""

    @staticmethod
    def verify_key_package(
        package: PublicKeyPackage, *, expected_user_id: str, expected_signing_key: bytes,
    ) -> bool:
        """Verify the signed package against the user's UTF-8 ID and pinned Ed25519 public key."""
        expected = TrustedIdentity(expected_user_id.encode("utf-8"), expected_signing_key)
        return KeyPackageService().verify_package(package, expected)
