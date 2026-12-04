from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Text, case
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import Constraint, SchemaItem
from sqlalchemy.sql.elements import ColumnElement

from Server.core.database import Base


class FriendRequest(Base):
    __tablename__: str = "friend_requests"

    request_id: Mapped[UUID] = mapped_column(primary_key=True)
    sender_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), index=True)
    recipient_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), index=True)
    status: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    __table_args__: tuple[SchemaItem, ...] = (
        CheckConstraint("sender_id <> recipient_id", name="ck_friend_requests_distinct_accounts"),
        CheckConstraint("status IN ('pending', 'accepted', 'declined')", name="ck_friend_requests_status"),
        Index(
            "uq_friend_requests_pending_pair", case((sender_id < recipient_id, sender_id), else_=recipient_id),
            case((sender_id < recipient_id, recipient_id), else_=sender_id), unique=True, postgresql_where=status == "pending",
            sqlite_where=status == "pending",
        ),
    )


class Friendship(Base):
    __tablename__: str = "friendships"
    __table_args__: tuple[Constraint, ...] = (
        CheckConstraint("account_low < account_high", name="ck_friendships_ordered_accounts"),
    )

    account_low: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), primary_key=True)
    account_high: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), primary_key=True, index=True)


def friend_account_id(account_id: UUID) -> ColumnElement[UUID]:
    return case(
        (Friendship.account_low == account_id, Friendship.account_high),
        (Friendship.account_high == account_id, Friendship.account_low),
    )
