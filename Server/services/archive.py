from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import ChatGroup, EpochMember, GroupEpoch, Message
from ..schemas.demo_group import DemoGroup
from ..schemas.archive_receipt import ArchiveReceipt
from ..schemas.archived_message_response import ArchivedMessageResponse
from ..schemas.encrypted_message_upload import EncryptedMessageUpload
from ..schemas.transcript_entry import TranscriptEntry
from .groups import Conflict, Forbidden, archived_count, current_epoch
from ..schemas.archive_status import ArchiveStatus
from Security.models.group_models.group_state import EPOCH_MESSAGE_LIMIT


class ArchiveNotFound(Exception):
    pass


class ArchiveClosed(Exception):
    pass


class ArchiveFull(Exception):
    pass


def status(db: Session, group_id: str, caller: str, epoch: int | None) -> ArchiveStatus:
    with db.begin():
        if db.get(ChatGroup, group_id, with_for_update={"read": True}) is None:
            raise ArchiveNotFound("Unknown group")
        active = current_epoch(db, group_id)
        selected = active if epoch is None else epoch
        if any(db.get(EpochMember, (group_id, item, caller)) is None for item in {active, selected}):
            raise Forbidden("Current and requested epoch membership is required")
        return ArchiveStatus(
            group_id=group_id, active_epoch=active, epoch=selected,
            accepted=archived_count(db, group_id, selected), limit=EPOCH_MESSAGE_LIMIT,
        )


def upload(
    db: Session, 
    group_id: str, 
    message_id: UUID, 
    caller: str,
    packet: EncryptedMessageUpload
) -> ArchiveReceipt:
    with db.begin():
        group = db.get(ChatGroup, group_id, with_for_update=True)
        if group is None:
            raise ArchiveNotFound("Unknown group")
        if db.get(GroupEpoch, (group_id, packet.epoch)) is None:
            raise ArchiveNotFound("Unknown epoch")
        if db.get(EpochMember, (group_id, packet.epoch, caller)) is None:
            raise Forbidden("Membership in the packet's epoch is required")

        message = db.get(Message, (group_id, message_id))
        if message is None:
            if packet.epoch != current_epoch(db, group_id):
                raise ArchiveClosed
            if archived_count(db, group_id, packet.epoch) >= EPOCH_MESSAGE_LIMIT:
                raise ArchiveFull
            message = Message(group_id=group_id, message_id=message_id,
                                        transcript_index=group.next_transcript_index,
                                        epoch=packet.epoch, ciphertext=packet.ciphertext,
                                        encrypted_sender_data=packet.encrypted_sender_data)
            db.add(message)
            group.next_transcript_index += 1
        elif (message.epoch != packet.epoch or message.ciphertext != packet.ciphertext or message.encrypted_sender_data != packet.encrypted_sender_data):
            raise Conflict("Message ID already holds a different packet")

        return ArchiveReceipt.model_validate(message, from_attributes=True)


def readable_messages(db: Session, group_id: str, caller: str):
    # A shared lock keeps the current roster stable until the read completes.
    if db.get(ChatGroup, group_id, with_for_update={"read": True}) is None:
        raise ArchiveNotFound("Unknown group")
    if db.get(EpochMember, (group_id, current_epoch(db, group_id), caller)) is None:
        raise Forbidden("Current group membership is required")

    epochs = select(EpochMember.epoch).where(
        EpochMember.group_id == group_id, EpochMember.user_id == caller
    )
    return select(Message).where(Message.group_id == group_id, Message.epoch.in_(epochs))


def transcript(db: Session, group_id: str, caller: str) -> list[TranscriptEntry]:
    with db.begin():
        query = readable_messages(db, group_id, caller).with_only_columns(
            Message.transcript_index, Message.message_id, Message.epoch
        ).order_by(Message.transcript_index)
        return [TranscriptEntry.model_validate(row) for row in db.execute(query).mappings()]


def retrieve(db: Session, group_id: str, index: int, caller: str) -> ArchivedMessageResponse:
    with db.begin():
        query = readable_messages(db, group_id, caller).where(Message.transcript_index == index)
        message = db.scalars(query).one_or_none()
        if message is None:
            raise ArchiveNotFound("Unknown transcript entry")
        return ArchivedMessageResponse.model_validate(message, from_attributes=True)

def demo_groups(db: Session) -> list[DemoGroup]:
    epoch = select(func.max(GroupEpoch.epoch)).where(GroupEpoch.group_id == ChatGroup.group_id).scalar_subquery()
    query = select(ChatGroup.group_id, ChatGroup.group_name, epoch.label("active_epoch"),
                   (ChatGroup.next_transcript_index - 1).label("last_transcript_index")).order_by(ChatGroup.group_id)
    with db.begin():
        return [DemoGroup.model_validate(row) for row in db.execute(query).mappings()]


def demo_transcript(db: Session, group_id: str) -> list[ArchivedMessageResponse]:
    with db.begin():
        if db.get(ChatGroup, group_id) is None:
            raise ArchiveNotFound("Unknown group")
        query = select(Message).where(Message.group_id == group_id).order_by(Message.transcript_index)
        return [ArchivedMessageResponse.model_validate(row, from_attributes=True) for row in db.scalars(query)]
