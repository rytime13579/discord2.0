from base64 import b64encode
from datetime import datetime, timezone

from Inspector.backend.capture import DemoCapture, Metadata, ReceiveLeaf


def test_round_trip_and_cutoff() -> None:
    key = b64encode(bytes(range(32))).decode("ascii")
    meta = Metadata(user_id="id", display_name="Alice", group_id="group", group_name="demo",
                    applied_epoch=2, captured_at=datetime.now(timezone.utc), last_transcript_index=7)
    capture = DemoCapture(format_version="1", metadata=meta, epoch_transcript_hash=key,
                          sender_data_secret=key, leaves=(None, ReceiveLeaf(
                              public_signing_key=key, chain_secret=key, next_generation=4)))
    assert DemoCapture.model_validate_json(capture.model_dump_json()) == capture
    assert [meta.relation(i) for i in (6, 7, 8)] == ["Before T", "Before T", "After T"]
