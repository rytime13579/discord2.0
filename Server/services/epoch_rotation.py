"""Reserve a bounded rotation opportunity under the caller's group row lock."""

from datetime import UTC, datetime, timedelta
from math import ceil
from uuid import UUID, uuid4

from sqlalchemy import delete
from sqlalchemy.orm import Session

from ..models.epoch_rotation_turn import EpochRotationTurn
from ..schemas.rotation_turn import RotationTurn
from .browser_presence import connected_devices

TURN_DURATION = timedelta(seconds=3)


def now() -> datetime:
    return datetime.now(UTC)


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def connected_at(available: dict[str, datetime], device_id: str) -> datetime | None:
    start = available.get(device_id)
    return None if start is None else utc(start)


def same_connection(turn: EpochRotationTurn, available: dict[str, datetime]) -> bool:
    if turn.connected_at is None:
        return True
    return connected_at(available, turn.device_id) == utc(turn.connected_at)


def request_turn(db: Session, group_id: str, epoch: int, caller: str) -> RotationTurn:
    at = now()
    available = dict(connected_devices(db, group_id, epoch, at))
    turn = db.get(EpochRotationTurn, (group_id, epoch))
    if turn is not None and utc(turn.deadline) > at and same_connection(turn, available):
        return response(turn, caller, at)

    skipped: set[str] = set()
    if turn is not None:
        skipped.update(turn.skipped_device_ids)
        skipped.add(turn.device_id)
    selected = next((device for device in available if device not in skipped), caller)
    if turn is None:
        turn = EpochRotationTurn(group_id=group_id, epoch=epoch)
        db.add(turn)
    turn.device_id = selected
    turn.connected_at = connected_at(available, selected)
    turn.deadline = at + TURN_DURATION
    turn.token = uuid4()
    turn.skipped_device_ids = sorted(skipped)
    return response(turn, caller, at)


def response(turn: EpochRotationTurn, caller: str, at: datetime) -> RotationTurn:
    return RotationTurn(
        token=turn.token if turn.device_id == caller else None,
        retry_after_ms=max(1, ceil((utc(turn.deadline) - at).total_seconds() * 1000)),
    )


def may_publish(db: Session, group_id: str, epoch: int, caller: str, token: UUID | None) -> bool:
    turn = db.get(EpochRotationTurn, (group_id, epoch))
    at = now()
    if turn is None or turn.token != token or turn.device_id != caller or utc(turn.deadline) <= at:
        return False
    if turn.connected_at is None:
        return True
    available = dict(connected_devices(db, group_id, epoch, at))
    return same_connection(turn, available)


def clear_turn(db: Session, group_id: str, epoch: int) -> None:
    _ = db.execute(delete(EpochRotationTurn).where(
        EpochRotationTurn.group_id == group_id, EpochRotationTurn.epoch == epoch,
    ))
