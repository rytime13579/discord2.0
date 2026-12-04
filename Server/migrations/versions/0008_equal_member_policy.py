"""Persist group authorization and the verified epoch transcript."""

import sqlalchemy as sa
from alembic import op

revision = "0008_equal_member_policy"
down_revision = "0007_history_pairing"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("chat_groups", sa.Column("policy", sa.Text(), nullable=False, server_default="legacy"))
    op.create_check_constraint("ck_chat_groups_policy", "chat_groups", "policy IN ('legacy', 'equal-member')")
    op.add_column("group_epochs", sa.Column("transcript_hash", sa.LargeBinary()))
    op.add_column("group_epochs", sa.Column("committer_user_id", sa.Text()))
    op.create_foreign_key(
        "fk_group_epochs_committer", "group_epochs", "users", ["committer_user_id"], ["user_id"],
    )
    op.add_column("group_epochs", sa.Column("previous_message_count", sa.BigInteger()))


def downgrade() -> None:
    op.drop_column("group_epochs", "previous_message_count")
    op.drop_constraint("fk_group_epochs_committer", "group_epochs", type_="foreignkey")
    op.drop_column("group_epochs", "committer_user_id")
    op.drop_column("group_epochs", "transcript_hash")
    op.drop_constraint("ck_chat_groups_policy", "chat_groups", type_="check")
    op.drop_column("chat_groups", "policy")
