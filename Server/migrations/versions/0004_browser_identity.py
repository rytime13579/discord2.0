"""Add browser accounts, device principals, and cookie sessions."""

import sqlalchemy as sa
from alembic import op

revision = "0004_browser_identity"
down_revision = "0003_membership_deliveries"
branch_labels = None
depends_on = None


def upgrade() -> None:
    _ = op.create_table(
        "browser_accounts",
        sa.Column("account_id", sa.Uuid(), primary_key=True),
        sa.Column("username", sa.Text(), nullable=False, unique=True),
        sa.Column("password_salt", sa.LargeBinary(), nullable=False),
        sa.Column("password_hash", sa.LargeBinary(), nullable=False),
    )
    _ = op.create_table(
        "browser_devices",
        sa.Column("device_id", sa.Text(), sa.ForeignKey("users.user_id"), primary_key=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), nullable=False),
        sa.Column("signing_public_key", sa.LargeBinary(), nullable=False, unique=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("account_id", "device_id"),
    )
    op.create_index("ix_browser_devices_account_id", "browser_devices", ["account_id"])
    _ = op.create_table(
        "browser_sessions",
        sa.Column("session_id", sa.Uuid(), primary_key=True),
        sa.Column("token_digest", sa.LargeBinary(), nullable=False, unique=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), nullable=False),
        sa.Column("device_id", sa.Text()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(("account_id", "device_id"), ("browser_devices.account_id", "browser_devices.device_id")),
    )
    op.create_index("ix_browser_sessions_account_id", "browser_sessions", ["account_id"])
    op.create_index("ix_browser_sessions_device_id", "browser_sessions", ["device_id"])


def downgrade() -> None:
    op.drop_table("browser_sessions")
    op.drop_table("browser_devices")
    op.drop_table("browser_accounts")
