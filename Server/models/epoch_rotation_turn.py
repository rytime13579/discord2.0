from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, DateTime, ForeignKey, ForeignKeyConstraint, JSON, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import Constraint

from Server.core.database import Base


class EpochRotationTurn(Base):
    __tablename__: str = "epoch_rotation_turns"
    __table_args__: tuple[Constraint, ...] = (
        ForeignKeyConstraint(["group_id", "epoch"], ["group_epochs.group_id", "group_epochs.epoch"]),
    )

    group_id: Mapped[str] = mapped_column(Text, primary_key=True)
    epoch: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    device_id: Mapped[str] = mapped_column(Text, ForeignKey("browser_devices.device_id"))
    connected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deadline: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    token: Mapped[UUID] = mapped_column(Uuid)
    skipped_device_ids: Mapped[list[str]] = mapped_column(JSON)
