"""Store account membership and explicit browser group approval."""

from alembic import op
import sqlalchemy as sa

revision = "0013_account_group_access"
down_revision = "0012_merge_people_and_rotation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("browser_accounts", sa.Column("group_bootstrap", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("browser_devices", sa.Column("group_approved", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.execute("UPDATE browser_devices SET group_approved = true WHERE revoked_at IS NULL")

    _ = op.create_table(
        "group_account_members",
        sa.Column("group_id", sa.Text(), sa.ForeignKey("chat_groups.group_id"), primary_key=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), primary_key=True),
    )
    op.create_index("ix_group_account_members_account_id", "group_account_members", ["account_id"])
    op.execute("""
        INSERT INTO group_account_members (group_id, account_id)
        SELECT DISTINCT member.group_id, device.account_id
        FROM epoch_members AS member
        JOIN chat_groups AS chat ON chat.group_id = member.group_id
        JOIN browser_devices AS device ON device.device_id = member.user_id
        JOIN (
            SELECT group_id, max(epoch) AS epoch FROM group_epochs GROUP BY group_id
        ) AS latest ON latest.group_id = member.group_id AND latest.epoch = member.epoch
        WHERE chat.policy = 'equal-member'
    """)

    op.execute("""
        UPDATE group_invitations AS invitation
        SET status = 'expired'
        FROM group_account_members AS member
        WHERE invitation.group_id = member.group_id
          AND invitation.status IN ('pending', 'accepted', 'claimed')
          AND (
            invitation.invitee_account_id = member.account_id
            OR EXISTS (
                SELECT 1 FROM browser_devices AS device
                WHERE device.device_id = invitation.invitee_user_id AND device.account_id = member.account_id
            )
          )
    """)

    _ = op.create_table(
        "device_join_requests",
        sa.Column("request_id", sa.Uuid(), primary_key=True),
        sa.Column("group_id", sa.Text(), sa.ForeignKey("chat_groups.group_id"), nullable=False),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("browser_accounts.account_id"), nullable=False),
        sa.Column("device_id", sa.Text(), nullable=False),
        sa.Column("package_id", sa.Text(), sa.ForeignKey("key_packages.package_id"), nullable=False, unique=True),
        sa.Column("status", sa.Text(), nullable=False, server_default="pending"),
        sa.Column("joined_epoch", sa.BigInteger()),
        sa.ForeignKeyConstraint(["account_id", "device_id"], ["browser_devices.account_id", "browser_devices.device_id"]),
        sa.ForeignKeyConstraint(["group_id", "joined_epoch"], ["group_epochs.group_id", "group_epochs.epoch"]),
        sa.UniqueConstraint("group_id", "joined_epoch", name="uq_device_join_group_epoch"),
        sa.UniqueConstraint("request_id", "group_id", "joined_epoch", "device_id", name="uq_device_join_delivery"),
        sa.CheckConstraint("status IN ('pending', 'completed', 'cancelled')", name="ck_device_join_status"),
        sa.CheckConstraint("(status = 'completed') = (joined_epoch IS NOT NULL)", name="ck_device_join_epoch"),
    )
    op.create_index("ix_device_join_device", "device_join_requests", ["device_id"])
    op.create_index("uq_device_join_pending", "device_join_requests", ["group_id", "device_id"], unique=True,
                    postgresql_where=sa.text("status = 'pending'"))
    op.add_column("membership_deliveries", sa.Column("device_join_request_id", sa.Uuid()))
    op.create_foreign_key("fk_membership_delivery_device_join", "membership_deliveries", "device_join_requests",
                          ["device_join_request_id", "group_id", "epoch", "recipient_user_id"],
                          ["request_id", "group_id", "joined_epoch", "device_id"])
    op.create_check_constraint("ck_membership_delivery_device_join", "membership_deliveries",
                               "device_join_request_id IS NULL OR (kind = 'welcome' AND invitation_id IS NULL)")


def downgrade() -> None:
    op.drop_constraint("fk_membership_delivery_device_join", "membership_deliveries", type_="foreignkey")
    op.drop_constraint("ck_membership_delivery_device_join", "membership_deliveries", type_="check")
    op.drop_column("membership_deliveries", "device_join_request_id")
    op.drop_table("device_join_requests")
    op.drop_table("group_account_members")
    op.drop_column("browser_devices", "group_approved")
    op.drop_column("browser_accounts", "group_bootstrap")
