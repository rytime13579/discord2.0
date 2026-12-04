"""Route transaction-scoped PostgreSQL hints to authenticated browser connections."""

import asyncio
import logging
from collections.abc import AsyncGenerator, Iterable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from hashlib import sha256
from uuid import UUID

from psycopg import AsyncConnection, Error
from sqlalchemy import func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models import BrowserDevice, EpochMember, Friendship, GroupEpoch
from ..models.friendship import friend_account_id

CHANNEL = "browser_chat_updates"
logger = logging.getLogger(__name__)


def device_topic(device_id: str) -> str:
    return "device:" + sha256(device_id.encode()).hexdigest()


def account_topic(account_id: UUID) -> str:
    return f"account:{account_id}"


def notify(db: Session, topics: Iterable[str]) -> None:
    if db.get_bind().dialect.name == "postgresql":
        for topic in set(topics):
            # PostgreSQL only releases NOTIFY when this transaction commits.
            _ = db.execute(select(func.pg_notify(CHANNEL, topic)))


def notify_devices(db: Session, *device_ids: str) -> None:
    notify(db, (device_topic(device_id) for device_id in device_ids))


def notify_friends(db: Session, account_id: UUID) -> None:
    friends = db.scalars(select(friend_account_id(account_id)).where(
        (Friendship.account_low == account_id) | (Friendship.account_high == account_id),
    ))
    notify(db, (account_topic(friend) for friend in friends))


def notify_group(db: Session, group_id: str, epoch: int) -> None:
    devices = list(db.scalars(
        select(BrowserDevice.device_id).join(EpochMember, EpochMember.user_id == BrowserDevice.device_id)
        .where(EpochMember.group_id == group_id, EpochMember.epoch == epoch, BrowserDevice.revoked_at.is_(None)),
    ))
    notify_devices(db, *devices)


def notify_member_groups(db: Session, device_id: str) -> None:
    latest = select(func.max(GroupEpoch.epoch)).where(GroupEpoch.group_id == EpochMember.group_id).correlate(EpochMember)
    memberships = list(db.execute(select(EpochMember.group_id, EpochMember.epoch).where(
        EpochMember.user_id == device_id, EpochMember.epoch == latest.scalar_subquery(),
    )).tuples())
    for group_id, epoch in memberships:
        notify_group(db, group_id, epoch)


def notify_revocation(db: Session, device_id: str) -> None:
    notify_devices(db, device_id)
    notify_member_groups(db, device_id)


@dataclass(eq=False)
class Subscription:
    topics: frozenset[str]
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    interrupted: bool = False


class LiveUpdates:
    def __init__(self) -> None:
        self._subscriptions: set[Subscription] = set()
        self._ready: asyncio.Event = asyncio.Event()
        self._listener: asyncio.Task[None] | None = None

    @asynccontextmanager
    async def subscribe(self, *topics: str) -> AsyncGenerator[Subscription, None]:
        subscription = Subscription(frozenset(topics))
        self._subscriptions.add(subscription)
        if self._listener is None or self._listener.done():
            self._listener = asyncio.create_task(self._listen())
        try:
            _ = await asyncio.wait_for(self._ready.wait(), timeout=5)
            yield subscription
        finally:
            self._subscriptions.discard(subscription)

    async def close(self) -> None:
        if self._listener is not None:
            _ = self._listener.cancel()
            with suppress(asyncio.CancelledError):
                await self._listener

    async def _listen(self) -> None:
        try:
            url = make_url(get_settings().database_url.get_secret_value()).set(drivername="postgresql")
            async with await AsyncConnection.connect(url.render_as_string(hide_password=False), autocommit=True,
                                                     connect_timeout=4) as connection:
                _ = await connection.execute(f"LISTEN {CHANNEL}")
                self._ready.set()
                async for notice in connection.notifies():
                    for subscription in self._subscriptions:
                        if notice.payload in subscription.topics:
                            subscription.changed.set()
        except Error:
            logger.warning("Browser live update listener lost its PostgreSQL connection")
        finally:
            self._ready.clear()
            for subscription in self._subscriptions:
                subscription.interrupted = True
                subscription.changed.set()
