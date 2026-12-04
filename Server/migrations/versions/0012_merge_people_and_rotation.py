"""Join the people and devices and epoch rotation migration branches."""

revision = "0012_merge_people_and_rotation"
down_revision = ("0008_people_and_devices", "0011_epoch_rotation_turns")
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
