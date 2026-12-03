from dataclasses import dataclass, field
from typing import Literal
from uuid import UUID

from .group_summary import GroupSummary

DeliveryKind = Literal["commit", "welcome", "removed", "rotation"]
LeafRoster = tuple[str | None, ...]


@dataclass(frozen=True, slots=True)
class MembershipArtifact:
    delivery_id: UUID
    recipient_user_id: str
    kind: DeliveryKind
    payload: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class MembershipDelivery:
    artifact: MembershipArtifact
    group: GroupSummary
    epoch: int
    roster: LeafRoster
    invitation_id: UUID | None
    package_id: str | None


@dataclass(frozen=True, slots=True)
class MembershipPublication:
    group_id: str
    epoch: int
    roster: LeafRoster
    invitation_id: UUID | None
    deliveries: tuple[MembershipArtifact, ...]


@dataclass(frozen=True, slots=True)
class StagedMembership:
    publication: MembershipPublication
    snapshot: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class AppliedMembership:
    epoch: int
    roster: LeafRoster
    active: bool = True


@dataclass(frozen=True, slots=True)
class MembershipSyncResult:
    applied: int
    deferred: int
