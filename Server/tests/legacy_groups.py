"""Create stored groups that predate authenticated group policy registration."""

from Server.core import dependencies
from Server.models import ChatGroup
from Server.services.groups import store_epoch


def seed_legacy_group(group_id: str, founder: str, name: str) -> None:
    with dependencies.get_session_factory().begin() as db:
        db.add(ChatGroup(group_id=group_id, founder_user_id=founder, group_name=name))
        db.flush()
        store_epoch(db, group_id, 0, [founder])
