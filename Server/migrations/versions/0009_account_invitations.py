"""Address new invitations to browser accounts and bind the accepting device."""

import sqlalchemy as sa
from alembic import op

revision = "0009_account_invitations"
down_revision = "0008_equal_member_policy"
branch_labels = None
depends_on = None

TABLE = "group_invitations"


def upgrade() -> None:
    op.alter_column(TABLE, "invitee_user_id", nullable=True)
    for party in ("inviter", "invitee"):
        account = f"{party}_account_id"
        op.add_column(TABLE, sa.Column(account, sa.Uuid(), sa.ForeignKey("browser_accounts.account_id")))
        op.create_foreign_key(
            f"fk_group_invitation_{party}_device", TABLE, "browser_devices",
            [account, f"{party}_user_id"], ["account_id", "device_id"],
        )
        op.create_index(f"ix_group_invitations_{party}_account", TABLE, [account])
    op.create_check_constraint(
        "ck_group_invitation_address", TABLE,
        "(inviter_account_id IS NULL) = (invitee_account_id IS NULL) "
        + "AND (invitee_user_id IS NOT NULL OR invitee_account_id IS NOT NULL)",
    )
    op.drop_constraint("ck_group_invitation_package", TABLE, type_="check")
    op.create_check_constraint(
        "ck_group_invitation_package", TABLE,
        "status NOT IN ('accepted', 'claimed', 'completed') "
        + "OR (package_id IS NOT NULL AND invitee_user_id IS NOT NULL)",
    )
    op.create_index(
        "uq_group_invitations_active_account", TABLE, ["group_id", "invitee_account_id"], unique=True,
        postgresql_where=sa.text("status IN ('pending', 'accepted', 'claimed')"),
    )


def downgrade() -> None:
    # Accepted invitations, including completed deliveries, retain their device address.
    op.execute(sa.text("DELETE FROM group_invitations WHERE invitee_user_id IS NULL"))
    op.drop_index("uq_group_invitations_active_account", table_name=TABLE)
    op.drop_constraint("ck_group_invitation_address", TABLE, type_="check")
    op.drop_constraint("ck_group_invitation_package", TABLE, type_="check")
    op.create_check_constraint(
        "ck_group_invitation_package", TABLE,
        "status NOT IN ('accepted', 'claimed', 'completed') OR package_id IS NOT NULL",
    )
    for party in ("inviter", "invitee"):
        op.drop_index(f"ix_group_invitations_{party}_account", table_name=TABLE)
        op.drop_constraint(f"fk_group_invitation_{party}_device", TABLE, type_="foreignkey")
        op.drop_column(TABLE, f"{party}_account_id")
    op.alter_column(TABLE, "invitee_user_id", nullable=False)
