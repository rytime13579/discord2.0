from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, LargeBinary, Text, false
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import Constraint

from Server.core.database import Base


class GroupEpoch(Base):
    __tablename__: str = "group_epochs"
    __table_args__: tuple[Constraint, ...] = (
        CheckConstraint("epoch >= 0", name="ck_group_epochs_nonnegative_epoch"),
    )

    group_id: Mapped[str] = mapped_column(
        Text, ForeignKey("chat_groups.group_id"), primary_key=True
    )
    epoch: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    transcript_hash: Mapped[bytes | None] = mapped_column(LargeBinary)
    committer_user_id: Mapped[str | None] = mapped_column(Text, ForeignKey("users.user_id"))
    previous_message_count: Mapped[int | None] = mapped_column(BigInteger)
    delivery_pruned: Mapped[bool] = mapped_column(server_default=false())
