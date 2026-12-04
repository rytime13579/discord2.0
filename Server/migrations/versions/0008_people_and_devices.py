"""Add account friendships and nullable browser device metadata."""

import sqlalchemy as sa
from alembic import op

revision = "0008_people_and_devices"
down_revision = "0007_history_pairing"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for column in ("browser_name", "os_name", "label"):
        op.add_column("browser_devices", sa.Column(column, sa.Text()))
    _ = op.create_table(
        "friend_requests",
        sa.Column("request_id", sa.Uuid(), primary_key=True),
        sa.Column("sender_id", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), nullable=False),
        sa.Column("recipient_id", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("sender_id <> recipient_id", name="ck_friend_requests_distinct_accounts"),
        sa.CheckConstraint("status IN ('pending', 'accepted', 'declined')", name="ck_friend_requests_status"),
    )
    op.create_index("ix_friend_requests_sender_id", "friend_requests", ["sender_id"])
    op.create_index("ix_friend_requests_recipient_id", "friend_requests", ["recipient_id"])
    op.create_index(
        "uq_friend_requests_pending_pair", "friend_requests",
        [sa.text("(CASE WHEN sender_id < recipient_id THEN sender_id ELSE recipient_id END)"),
         sa.text("(CASE WHEN sender_id < recipient_id THEN recipient_id ELSE sender_id END)")],
        unique=True, postgresql_where=sa.text("status = 'pending'"),
    )
    _ = op.create_table(
        "friendships",
        sa.Column("account_low", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), primary_key=True),
        sa.Column("account_high", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), primary_key=True),
        sa.CheckConstraint("account_low < account_high", name="ck_friendships_ordered_accounts"),
    )
    op.create_index("ix_friendships_account_high", "friendships", ["account_high"])


def downgrade() -> None:
    op.drop_table("friendships")
    op.drop_table("friend_requests")
    for column in ("label", "os_name", "browser_name"):
        op.drop_column("browser_devices", column)
