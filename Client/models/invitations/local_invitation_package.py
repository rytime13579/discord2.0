from dataclasses import dataclass, field
from uuid import UUID

from Security.models.key_models.key_package import PrivateKeyPackage, PublicKeyPackage


@dataclass(frozen=True, slots=True)
class LocalInvitationPackage:
    user_id: str
    invitation_id: UUID
    public_package: PublicKeyPackage
    private_package: PrivateKeyPackage = field(repr=False)
