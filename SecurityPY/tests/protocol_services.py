"""Test adapters for direct protocol and ratchet checks."""

from typing import final

from SecurityPY._services.group_services.group_service import _GroupService
from SecurityPY._services.message_services.message_service import _MessageService


@final
class ProtocolGroups(_GroupService):
    create_group = _GroupService._create_group
    add_member = _GroupService._add_member
    remove_member = _GroupService._remove_member
    rotate_epoch = _GroupService._rotate_epoch
    apply_commit = _GroupService._apply_commit
    accept_welcome = _GroupService._accept_welcome


@final
class ProtocolMessages(_MessageService):
    advance_ratchet = _MessageService._advance_ratchet
    encrypt = _MessageService._encrypt
    decrypt = _MessageService._decrypt
    decrypt_with_sender = _MessageService._decrypt_with_sender
