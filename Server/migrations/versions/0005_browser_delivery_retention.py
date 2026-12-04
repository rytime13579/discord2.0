"""Keep replay receipts after pruning completed browser delivery batches."""

import sqlalchemy as sa
from alembic import op

revision = "0005_browser_delivery_retention"
down_revision = "0004_browser_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("group_epochs", sa.Column("delivery_pruned", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("messages", sa.Column("payload_digest", sa.LargeBinary()))
    op.add_column("membership_deliveries", sa.Column("payload_digest", sa.LargeBinary()))


def downgrade() -> None:
    # An older server cannot interpret receipt rows whose encrypted payloads were pruned.
    op.execute("DELETE FROM messages WHERE payload_digest IS NOT NULL")
    op.execute("DELETE FROM membership_deliveries WHERE payload_digest IS NOT NULL")
    op.drop_column("membership_deliveries", "payload_digest")
    op.drop_column("messages", "payload_digest")
    op.drop_column("group_epochs", "delivery_pruned")
