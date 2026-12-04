from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, LargeBinary, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import Constraint

from Server.core.database import Base


class HistoryBackup(Base):
    __tablename__: str = "history_backups"
    __table_args__: tuple[Constraint, ...] = (CheckConstraint("version > 0", name="ck_history_backup_version"),)

    account_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"), primary_key=True)
    version: Mapped[int] = mapped_column(BigInteger)
    salt: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)


class HistoryEntry(Base):
    __tablename__: str = "history_entries"
    __table_args__: tuple[Constraint, ...] = (
        CheckConstraint("key_version > 0", name="ck_history_entry_key_version"),
        UniqueConstraint("account_id", "sequence", name="uq_history_account_sequence"),
    )

    account_id: Mapped[UUID] = mapped_column(ForeignKey("history_backups.account_id"), primary_key=True)
    message_id: Mapped[str] = mapped_column(Text, primary_key=True)
    sequence: Mapped[int] = mapped_column(BigInteger)
    key_version: Mapped[int] = mapped_column(BigInteger)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
