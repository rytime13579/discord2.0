"""Store expiring browser pairing requests and opaque relay envelopes."""

import sqlalchemy as sa
from alembic import op

revision = "0007_history_pairing"
down_revision = "0006_personal_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    _ = op.create_table(
        "history_pairings",
        sa.Column("pairing_id", sa.Uuid(), primary_key=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), nullable=False),
        sa.Column("requester_id", sa.Text(), sa.ForeignKey("browser_devices.device_id"), nullable=False),
        sa.Column("requester_session", sa.Uuid(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("approver_session", sa.Uuid()),
        sa.Column("response_key", sa.LargeBinary()),
        sa.Column("ciphertext", sa.LargeBinary()),
    )
    op.create_index("ix_history_pairings_expires_at", "history_pairings", ["expires_at"])


def downgrade() -> None:
    op.drop_table("history_pairings")
