"""Generate protocol fixtures with synthetic keys or verify the TypeScript interop output."""

import json
import sys
from hashlib import sha256
from hmac import digest
from pathlib import Path
from struct import pack
from typing import cast, final
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

from SecurityPY import (
    ApplicationMessage, EpochSecrets, ManagedGroupState, PrivateKeyPackage, Proposal, PublicKeyPackage,
    RatchetTree, SenderRatchet, SignedCommit, TrustedIdentity, UpdatePath, UpdatePathNode, Welcome, encode_epoch_zero,
)
from SecurityPY._services.group_services.group_service_helpers.commit_codec import (
    _encode_body, _encode_context, _genesis_transcript_hash,
)
from SecurityPY._services.group_services.group_service_helpers.epoch_key_schedule import (
    _derive_epoch_secrets, _derive_next_seed,
)
from SecurityPY._services.group_services.group_service_helpers.welcome_service import _WelcomeService
from SecurityPY._services.group_services.key_services.tree_key_service import _TreeKeyService
from SecurityPY.models._user import _User
from SecurityPY.tests.protocol_services import ProtocolMessages

TITLE = '\u00c9tude, "6200" \U0001f511'
GROUP_ID = "parity-\U0001f511"
PACKAGE_ID = "key-\u00e9"
TEXT = "\ufeffMessage: caf\u00e9 \U0001f511"
ALICE_SEED = bytes(range(32))
BOB_SEED = bytes(range(32, 64))
ALICE_LEAF = bytes(range(64, 96))
BOB_LEAF = bytes(range(96, 128))
BOB_INIT = bytes(range(128, 160))
SEED_ZERO = bytes(range(160, 192))
SEED_ONE = bytes(range(192, 224))
GUARD = bytes(range(224, 236))
COMMIT_SECRET = bytes(range(224, 256))
INFO = b"test hpke info"
HPKE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)


@final
class VectorWelcome(_WelcomeService):
    build = _WelcomeService._build_welcome
    open = _WelcomeService._open_welcome
    context = _WelcomeService._welcome_context


@final
class VectorTree(_TreeKeyService):
    expand = staticmethod(_TreeKeyService._expand)
    info = staticmethod(_TreeKeyService._hpke_info)
    build = _TreeKeyService._build_update
    process = _TreeKeyService._process_updates


def signing_key(user: _User) -> bytes:
    return user.signing_key.public_key().public_bytes_raw()


def public_key(private_key: X25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes_raw()


def participants() -> tuple[_User, _User, PrivateKeyPackage]:
    alice = _User("alice", "Alice", Ed25519PrivateKey.from_private_bytes(ALICE_SEED))
    bob = _User("caf\u00e9", "Bob", Ed25519PrivateKey.from_private_bytes(BOB_SEED))
    package = PrivateKeyPackage(
        PACKAGE_ID, X25519PrivateKey.from_private_bytes(BOB_INIT), X25519PrivateKey.from_private_bytes(BOB_LEAF),
    )
    return alice, bob, package


def group_state(epoch: int, alice: _User, bob: _User, package: PrivateKeyPackage) -> ManagedGroupState:
    leaf_key = X25519PrivateKey.from_private_bytes(ALICE_LEAF)
    ratchet_tree = RatchetTree()
    _ = ratchet_tree.insert_leaf(public_key(leaf_key))
    signing = signing_key(alice)
    transcript = _genesis_transcript_hash(GROUP_ID, TITLE, public_key(leaf_key), signing)
    if epoch:
        _ = ratchet_tree.insert_leaf(public_key(package.leaf_private_key))
        assert ratchet_tree.root is not None
        ratchet_tree.root.public_key = public_key(X25519PrivateKey.from_private_bytes(COMMIT_SECRET))
    return ManagedGroupState(
        GROUP_ID, TITLE, epoch, 0, ratchet_tree,
        _private_tree_keys={0: leaf_key},
        _epoch_secrets=_derive_epoch_secrets(SEED_ONE if epoch else SEED_ZERO),
        member_signing_keys=(signing, signing_key(bob)) if epoch else (signing,),
        transcript_hash=sha256(transcript).digest() if epoch else transcript,
    )


def secret_fields(secrets: EpochSecrets) -> dict[str, str]:
    return {
        "init_secret": secrets.init_secret.hex(),
        "encryption_secret": secrets.encryption_secret.hex(),
        "sender_data_secret": secrets.sender_data_secret.hex(),
        "confirmation_key": secrets.confirmation_key.hex(),
        "membership_key": secrets.membership_key.hex(),
    }


def vector() -> dict[str, object]:
    alice, bob, private = participants()
    unsigned = PublicKeyPackage(
        PACKAGE_ID, bob.user_id.encode(), public_key(private.init_private_key),
        public_key(private.leaf_private_key), signing_key(bob),
    )
    package = PublicKeyPackage(
        unsigned.package_id, unsigned.credential, unsigned.init_public_key,
        unsigned.leaf_public_key, unsigned.signing_public_key,
        bob.signing_key.sign(unsigned.serialize_unsigned()),
    )
    founder = group_state(0, alice, bob, private)
    state = group_state(1, alice, bob, private)
    welcome_service = VectorWelcome()
    welcome = welcome_service.build(alice, package, state, SEED_ONE)
    info = welcome_service.context(package.package_id, "info")
    signed_info = HPKE.decrypt(welcome.encrypted_group_info, private.init_private_key, info=info)
    with patch("SecurityPY._services.message_services.message_service.token_bytes", return_value=GUARD):
        message = ProtocolMessages().encrypt(alice, state, TEXT)

    context = _encode_context(founder)
    body = {
        action: _encode_body(context, SignedCommit(
            GROUP_ID, 0, 0, [Proposal(GROUP_ID, 0, 0, action, invitee, target)],
            UpdatePath(public_key(private.leaf_private_key), [UpdatePathNode(1, bytes([5]), {
                2: b"\x02", 10: b"\x0a", 1: b"\x01",
            })]), b"", b"",
        ))
        for action, invitee, target in (("add", package, None), ("remove", None, 2), ("rotate", None, None))
    }
    previous = _derive_epoch_secrets(SEED_ZERO)
    seed = _derive_next_seed(previous.init_secret, COMMIT_SECRET, body["add"])
    secrets = _derive_epoch_secrets(seed)
    tag = digest(secrets.confirmation_key, body["add"], "sha256")
    signed_commit = alice.signing_key.sign(body["add"] + tag)
    tree_update = VectorTree().build(state, state.ratchet_tree, _encode_context(state))
    tree_path = tree_update.update_path
    last_step = ProtocolMessages().advance_ratchet(SenderRatchet(SEED_ZERO, 0xffffffff))
    application_context = json.dumps(
        ["6200 application v1", GROUP_ID, 1, state.transcript_hash.hex()], separators=(",", ":"),
    ).encode()
    sender_header = pack(">II12s", 0, 0, GUARD)
    application_aad = application_context + sender_header
    return {
        "groupId": GROUP_ID, "title": TITLE, "text": TEXT, "packageId": PACKAGE_ID, "userId": bob.user_id,
        "aliceSeed": ALICE_SEED.hex(), "bobSeed": BOB_SEED.hex(),
        "aliceLeaf": ALICE_LEAF.hex(), "bobLeaf": BOB_LEAF.hex(), "bobInit": BOB_INIT.hex(),
        "aliceSigning": signing_key(alice).hex(), "bobSigning": signing_key(bob).hex(),
        "bobInitPublic": package.init_public_key.hex(), "bobLeafPublic": package.leaf_public_key.hex(),
        "sharedSecret": private.init_private_key.exchange(
            X25519PrivateKey.from_private_bytes(ALICE_LEAF).public_key(),
        ).hex(),
        "seedZero": SEED_ZERO.hex(), "seedOne": SEED_ONE.hex(), "guard": GUARD.hex(),
        "commitSecret": COMMIT_SECRET.hex(), "snapshot": encode_epoch_zero(founder).hex(),
        "genesis": founder.transcript_hash.hex(), "context": context.hex(),
        "packageUnsigned": package.serialize_unsigned().hex(), "packageSignature": package.signature.hex(),
        "commitBodies": {action: value.hex() for action, value in body.items()},
        "confirmationTag": tag.hex(), "commitSignature": signed_commit.hex(),
        "transcriptAfterCommit": sha256(body["add"] + tag).hexdigest(),
        "nextSeed": seed.hex(),
        "epochSecrets": secret_fields(secrets),
        "treeInfo": VectorTree().info(context, 0xffffffff, 256).hex(),
        "treeSecrets": {label: VectorTree().expand(SEED_ZERO, label.encode()).hex()
                        for label in ("path", "node", "commit")},
        "treeUpdate": {
            "leafPublicKey": tree_path.leaf_public_key.hex(),
            "nodes": [
                {"nodeIndex": node.node_index, "publicKey": node.public_key.hex(),
                 "encryptedPathSecrets": [[index, ciphertext.hex()] for index, ciphertext in node.encrypted_path_secrets.items()]}
                for node in tree_path.nodes
            ],
            "commitSecret": tree_update.secrets.commit_secret.hex(),
        },
        "welcomeContext": info.hex(), "welcomeBody": signed_info[64:].hex(), "welcomeSignature": signed_info[:64].hex(),
        "welcomeInfo": welcome.encrypted_group_info.hex(), "welcomeSecrets": welcome.encrypted_group_secrets.hex(),
        "messageContext": application_context.hex(),
        "messageHeader": sender_header.hex(),
        "messageAad": application_aad.hex(),
        "messageSignature": alice.signing_key.sign(b"6200 application signature v1/" + application_aad + TEXT.encode()).hex(),
        "messageMetadata": message.encrypted_sender_data.hex(), "messageCiphertext": message.ciphertext.hex(),
        "lastStep": {
            "key": last_step.message_key.hex(), "nonce": last_step.nonce.hex(),
            "nextChain": last_step.next_ratchet.chain_secret.hex(),
        },
        "hpkeInfo": INFO.hex(), "hpkeCiphertext": HPKE.encrypt(COMMIT_SECRET, private.init_private_key.public_key(), info=INFO).hex(),
    }


def verify_typescript(raw: dict[str, str]) -> None:
    alice, bob, package = participants()
    inviter = TrustedIdentity(alice.user_id.encode(), signing_key(alice))
    welcome = Welcome(PACKAGE_ID, bytes.fromhex(raw["welcomeSecrets"]), bytes.fromhex(raw["welcomeInfo"]))
    joined = VectorWelcome().open(bob, package, welcome, inviter)
    message = ApplicationMessage(
        GROUP_ID, 1, bytes.fromhex(raw["messageMetadata"]), bytes.fromhex(raw["messageCiphertext"]),
    )
    assert ProtocolMessages().decrypt(joined, message) == TEXT
    assert HPKE.decrypt(bytes.fromhex(raw["hpkeCiphertext"]), package.init_private_key, info=INFO) == COMMIT_SECRET
    path = UpdatePath(bytes.fromhex(raw["updateLeaf"]), [UpdatePathNode(
        1, bytes.fromhex(raw["updateParent"]), {2: bytes.fromhex(raw["updatePayload"])},
    )])
    update = VectorTree().process(joined, joined.ratchet_tree, 0, path, _encode_context(joined))
    assert update.commit_secret == bytes.fromhex(raw["updateCommitSecret"])
    print("Python opened the TypeScript HPKE ciphertext, Welcome, application message, and update path.")


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify-typescript"]:
        verify_typescript(cast(dict[str, str], json.load(sys.stdin)))
    elif sys.argv[1:] == ["--write"]:
        _ = Path(__file__).with_name("vectors.json").write_text(
            json.dumps(vector(), indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n",
        )
    else:
        print(json.dumps(vector(), indent=2, sort_keys=True))
