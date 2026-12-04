from datetime import datetime
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, LargeBinary, Text
from sqlalchemy.orm import Mapped, mapped_column

from Server.core.database import Base


class HistoryPairing(Base):
    __tablename__: str = "history_pairings"

    pairing_id: Mapped[UUID] = mapped_column(primary_key=True)
    account_id: Mapped[UUID] = mapped_column(ForeignKey("browser_accounts.account_id"))
    requester_id: Mapped[str] = mapped_column(Text, ForeignKey("browser_devices.device_id"))
    requester_session: Mapped[UUID] = mapped_column()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary)
    approver_session: Mapped[UUID | None] = mapped_column()
    response_key: Mapped[bytes | None] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
