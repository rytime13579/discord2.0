from uuid import UUID

from sqlalchemy import JSON, BigInteger, ForeignKey, ForeignKeyConstraint, LargeBinary, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import Constraint

from Server.core.database import Base


class MembershipDelivery(Base):
    __tablename__: str = "membership_deliveries"
    __table_args__: tuple[Constraint, ...] = (
        ForeignKeyConstraint(["group_id", "epoch"], ["group_epochs.group_id", "group_epochs.epoch"]),
        UniqueConstraint("group_id", "epoch", "recipient_user_id", name="uq_membership_delivery_recipient"),
    )

    delivery_id: Mapped[UUID] = mapped_column(primary_key=True)
    group_id: Mapped[str] = mapped_column(Text)
    epoch: Mapped[int] = mapped_column(BigInteger)
    recipient_user_id: Mapped[str] = mapped_column(Text, ForeignKey("users.user_id"), index=True)
    kind: Mapped[str] = mapped_column(Text)
    payload: Mapped[bytes] = mapped_column(LargeBinary)
    payload_digest: Mapped[bytes | None] = mapped_column(LargeBinary)
    leaf_user_ids: Mapped[list[str | None]] = mapped_column(JSON)
    invitation_id: Mapped[UUID | None] = mapped_column(ForeignKey("group_invitations.invitation_id"))
    acknowledged: Mapped[bool] = mapped_column(default=False, server_default="false")
