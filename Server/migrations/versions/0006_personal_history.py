"""Store account-scoped encrypted history and versioned key backups."""

import sqlalchemy as sa
from alembic import op

revision = "0006_personal_history"
down_revision = "0005_browser_delivery_retention"
branch_labels = None
depends_on = None


def upgrade() -> None:
    _ = op.create_table(
        "history_backups",
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), primary_key=True),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("salt", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.CheckConstraint("version > 0", name="ck_history_backup_version"),
    )
    _ = op.create_table(
        "history_entries",
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("history_backups.account_id"), primary_key=True),
        sa.Column("message_id", sa.Text(), primary_key=True),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("key_version", sa.BigInteger(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.CheckConstraint("key_version > 0", name="ck_history_entry_key_version"),
        sa.UniqueConstraint("account_id", "sequence", name="uq_history_account_sequence"),
    )


def downgrade() -> None:
    op.drop_table("history_entries")
    op.drop_table("history_backups")
