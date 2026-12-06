from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, ForeignKeyConstraint, Index, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import Constraint

from Server.core.database import Base

PENDING_JOIN = text("status = 'pending'")


class GroupAccountMember(Base):
    __tablename__: str = "group_account_members"

    group_id: Mapped[str] = mapped_column(Text, ForeignKey("chat_groups.group_id"), primary_key=True)
    account_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), primary_key=True, index=True)


class DeviceJoinRequest(Base):
    __tablename__: str = "device_join_requests"
    __table_args__: tuple[Constraint | Index, ...] = (
        ForeignKeyConstraint(["account_id", "device_id"], ["browser_devices.account_id", "browser_devices.device_id"]),
        ForeignKeyConstraint(["group_id", "joined_epoch"], ["group_epochs.group_id", "group_epochs.epoch"]),
        UniqueConstraint("group_id", "joined_epoch", name="uq_device_join_group_epoch"),
        UniqueConstraint("request_id", "group_id", "joined_epoch", "device_id", name="uq_device_join_delivery"),
        CheckConstraint("status IN ('pending', 'completed', 'cancelled')", name="ck_device_join_status"),
        CheckConstraint("(status = 'completed') = (joined_epoch IS NOT NULL)", name="ck_device_join_epoch"),
        Index("uq_device_join_pending", "group_id", "device_id", unique=True,
              postgresql_where=PENDING_JOIN, sqlite_where=PENDING_JOIN),
        Index("ix_device_join_device", "device_id"),
    )

    request_id: Mapped[UUID] = mapped_column(primary_key=True)
    group_id: Mapped[str] = mapped_column(Text, ForeignKey("chat_groups.group_id"))
    account_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"))
    device_id: Mapped[str] = mapped_column(Text)
    package_id: Mapped[str] = mapped_column(Text, ForeignKey("key_packages.package_id"), unique=True)
    status: Mapped[str] = mapped_column(Text, server_default="pending")
    joined_epoch: Mapped[int | None] = mapped_column(BigInteger)
