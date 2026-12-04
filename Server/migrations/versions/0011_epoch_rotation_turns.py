"""Serialize opportunities for enrolled browsers to rotate a full epoch."""

import sqlalchemy as sa
from alembic import op

revision = "0011_epoch_rotation_turns"
down_revision = "0010_browser_presence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    _ = op.create_table(
        "epoch_rotation_turns",
        sa.Column("group_id", sa.Text(), primary_key=True),
        sa.Column("epoch", sa.BigInteger(), primary_key=True),
        sa.Column("device_id", sa.Text(), sa.ForeignKey("browser_devices.device_id"), nullable=False),
        sa.Column("connected_at", sa.DateTime(timezone=True)),
        sa.Column("deadline", sa.DateTime(timezone=True), nullable=False),
        sa.Column("token", sa.Uuid(), nullable=False),
        sa.Column("skipped_device_ids", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["group_id", "epoch"], ["group_epochs.group_id", "group_epochs.epoch"]),
    )


def downgrade() -> None:
    op.drop_table("epoch_rotation_turns")
