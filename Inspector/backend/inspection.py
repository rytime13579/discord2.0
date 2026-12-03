from base64 import b64decode
from collections.abc import Sequence
from uuid import UUID

from cryptography.exceptions import InvalidSignature, InvalidTag
from pydantic import BaseModel, Field, ValidationError

from Security.models.group_models.group_state import SenderRatchet
from Security.models.key_models.protocols.application_message import ApplicationMessage
from Security.services.message_services.message_service import MessageKey, MessageService, MissingSenderGeneration
from .contracts import DemoEnvelope, InspectionResponse, InspectionRow, MessageKeyResult
from .capture import DemoCapture


class ArchiveEntry(BaseModel):
    transcript_index: int = Field(gt=0)
    ciphertext: str | None = None
    epoch: int | None = None
    message_id: UUID | None = None


def _packet(envelope: DemoEnvelope) -> ApplicationMessage:
    return ApplicationMessage(envelope.group_id, envelope.epoch, envelope.encrypted_sender_data, envelope.ciphertext)


def try_message_key(capture: DemoCapture, item: object, material: MessageKey) -> MessageKeyResult:
    meta = capture.metadata
    entry = ArchiveEntry.model_validate(item)
    if entry.epoch is None or entry.epoch != meta.applied_epoch:
        return MessageKeyResult(result="Missing capture context")
    try:
        envelope = DemoEnvelope.model_validate(item)
    except ValidationError:
        return MessageKeyResult(result="Could not test")
    if envelope.group_id != meta.group_id:
        return MessageKeyResult(result="Authentication failed")

    def signing_key(leaf: int) -> bytes:
        member = capture.leaves[leaf] if leaf < len(capture.leaves) else None
        if member is None:
            raise KeyError(leaf)
        return b64decode(member.public_signing_key)

    try:
        plaintext = MessageService().open_with_message_key(
            _packet(envelope), b64decode(capture.epoch_transcript_hash),
            b64decode(capture.sender_data_secret), signing_key, material,
        )
    except (InvalidTag, InvalidSignature, KeyError, ValueError):
        return MessageKeyResult(result="Authentication failed")
    return MessageKeyResult(result="Decrypted", plaintext=plaintext)


def inspect(capture: DemoCapture, archive: Sequence[object]) -> InspectionResponse:
    meta = capture.metadata
    chains = {i: SenderRatchet(b64decode(leaf.chain_secret), leaf.next_generation)
              for i, leaf in enumerate(capture.leaves) if leaf}
    transcript_hash = b64decode(capture.epoch_transcript_hash)
    sender_secret = b64decode(capture.sender_data_secret)
    messages = MessageService()
    rows: dict[int, InspectionRow] = {}
    pending: list[tuple[int, ApplicationMessage]] = []

    def sender(leaf: int) -> tuple[bytes, SenderRatchet]:
        chain = chains[leaf]
        member = capture.leaves[leaf]
        if member is None:
            raise KeyError(leaf)
        return b64decode(member.public_signing_key), chain

    for item in archive:
        entry = ArchiveEntry.model_validate(item)
        number = entry.transcript_index
        if number in rows:
            raise ValueError("Duplicate transcript index.")
        rows[number] = InspectionRow(transcript_index=number, epoch=entry.epoch, message_id=entry.message_id, ciphertext=entry.ciphertext, relation=meta.relation(number), result="Could not test")
        try:
            envelope = DemoEnvelope.model_validate(item)
        except ValidationError:
            continue
        if envelope.group_id == meta.group_id and envelope.ciphertext and envelope.encrypted_sender_data:
            pending.append((number, _packet(envelope)))

    # Archive order may differ from sender generation order. Retry only gaps
    # when another verified envelope advanced a chain in the previous pass.
    while pending:
        deferred: list[tuple[int, ApplicationMessage]] = []
        progressed = False
        for number, packet in pending:
            row = rows[number]
            try:
                leaf, text, chain = messages.open_envelope(packet, transcript_hash,
                                                           sender_secret, sender)
            except MissingSenderGeneration:
                deferred.append((number, packet))
            except (InvalidTag, InvalidSignature):
                row.result = "Authentication failed"
            except (KeyError, ValueError):
                continue
            else:
                if packet.epoch == meta.applied_epoch:
                    chains[leaf] = chain
                    row.result, row.plaintext = "Decrypted", text
                    row.ciphertext = None
                    progressed = True
        if not progressed:
            break
        pending = deferred

    return InspectionResponse(capture=meta, rows=[rows[i] for i in sorted(rows)])
