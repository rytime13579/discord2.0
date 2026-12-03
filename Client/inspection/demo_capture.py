from base64 import b64encode
from datetime import datetime, timezone

from Inspector.backend.capture import DemoCapture, Metadata, ReceiveLeaf
from Security.models.group_models.managed_group_state import ManagedGroupState
from Security.services.message_services.message_service import MessageService

from ..models.accounts.user_profile import UserProfile


def encoded(value: bytes) -> str:
    return b64encode(value).decode("ascii")


def freeze(state: ManagedGroupState, profile: UserProfile, cutoff: int) -> DemoCapture:
    secrets = state.epoch_secrets
    if secrets is None:
        raise ValueError("Sync the selected group before capturing.")
    chains = MessageService().current_receive_chains(state)
    leaves = tuple(
        ReceiveLeaf(public_signing_key=encoded(key), chain_secret=encoded(chain.chain_secret),
                    next_generation=chain.next_generation) if key and chain else None
        for key, chain in zip(state.member_signing_keys, chains, strict=True)
    )
    return DemoCapture(format_version="1", metadata=Metadata(
        user_id=profile.id, display_name=profile.display_name, group_id=state.group_id,
        group_name=state.title, applied_epoch=state.epoch, captured_at=datetime.now(timezone.utc),
        last_transcript_index=cutoff), epoch_transcript_hash=encoded(state.transcript_hash),
        sender_data_secret=encoded(secrets.sender_data_secret), leaves=leaves)
