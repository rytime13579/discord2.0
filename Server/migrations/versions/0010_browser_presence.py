"""Persist authenticated live connections for device presence."""

import sqlalchemy as sa
from alembic import op

revision = "0010_browser_presence"
down_revision = "0009_account_invitations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = "browser_live_connections"
    _ = op.create_table(
        table,
        sa.Column("connection_id", sa.Uuid(), primary_key=True),
        sa.Column("device_id", sa.Text(), sa.ForeignKey("browser_devices.device_id"), nullable=False),
        sa.Column("session_id", sa.Uuid(), sa.ForeignKey("browser_sessions.session_id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_digest", sa.LargeBinary(), nullable=False),
        sa.Column("connected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_browser_live_connections_device_id", table, ["device_id"])
    op.create_index("ix_browser_live_connections_session_id", table, ["session_id"])


def downgrade() -> None:
    op.drop_table("browser_live_connections")
