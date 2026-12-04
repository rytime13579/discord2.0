"""Local identities for API tests that create their own accounts."""

from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from SecurityPY import ClientSecurity


@dataclass(frozen=True)
class ClientAccount:
    user_id: str
    display_name: str
    signing_key: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate, repr=False)

    def security(self) -> ClientSecurity:
        return ClientSecurity(self.user_id, self.display_name, self.signing_key.private_bytes_raw())
