"""Store membership deliveries in the same transaction as the epoch roster."""

import sqlalchemy as sa
from alembic import op

revision = "0003_membership_deliveries"
down_revision = "0002_registration_invites"
branch_labels = None
depends_on = None


def upgrade() -> None:
    _ = op.create_table(
        "membership_deliveries",
        sa.Column("delivery_id", sa.Uuid(), primary_key=True),
        sa.Column("group_id", sa.Text(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("recipient_user_id", sa.Text(), sa.ForeignKey("users.user_id"), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
        sa.Column("leaf_user_ids", sa.JSON(), nullable=False),
        sa.Column("invitation_id", sa.Uuid(), sa.ForeignKey("group_invitations.invitation_id")),
        sa.Column("acknowledged", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.ForeignKeyConstraint(["group_id", "epoch"], ["group_epochs.group_id", "group_epochs.epoch"]),
        sa.UniqueConstraint("group_id", "epoch", "recipient_user_id", name="uq_membership_delivery_recipient"),
    )
    op.create_index("ix_membership_deliveries_recipient_user_id", "membership_deliveries", ["recipient_user_id"])


def downgrade() -> None:
    op.drop_table("membership_deliveries")
