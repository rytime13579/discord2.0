from dataclasses import dataclass, field
from uuid import UUID

from SecurityPY import PrivateKeyPackage, PublicKeyPackage


@dataclass(frozen=True, slots=True)
class LocalInvitationPackage:
    user_id: str
    invitation_id: UUID
    public_package: PublicKeyPackage
    private_package: PrivateKeyPackage = field(repr=False)
