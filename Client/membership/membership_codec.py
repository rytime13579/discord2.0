"""Versioned encodings for membership artifacts and private local snapshots."""

from json import dumps, loads
from typing import cast
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from Security.models.group_models.group_state import EpochSecrets, SenderRatchet
from Security.models.group_models.managed_group_state import ManagedGroupState
from Security.models.group_models.ratchet_tree import RatchetTree, TreeNode
from Security.models.key_models.key_package import PublicKeyPackage
from Security.models.key_models.protocols.commit import SignedCommit
from Security.models.key_models.protocols.proposal import Proposal, UpdatePath, UpdatePathNode
from Security.models.key_models.protocols.welcome import Welcome

from ..models.groups.membership import LeafRoster, MembershipArtifact, MembershipPublication


def _encode(document: object) -> bytes:
    return dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _document(blob: bytes, versions: tuple[int, ...] = (1,)) -> dict[str, object]:
    try:
        data = _object(cast(object, loads(blob.decode("utf-8"))))
        if _index(data.get("version")) in versions:
            return data
    except (ValueError, RecursionError):
        pass
    raise ValueError("Invalid or unsupported membership encoding.")


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("Invalid membership object.")
    return cast(dict[str, object], value)


def _array(value: object) -> list[object]:
    if not isinstance(value, list):
        raise ValueError("Invalid membership array.")
    return cast(list[object], value)


def _string(value: object) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("Invalid membership text.")
    return value


def _index(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("Invalid membership index.")
    return value


def _binary(value: object, *, length: int | None = None, empty: bool = False) -> bytes:
    if isinstance(value, str):
        try:
            decoded = bytes.fromhex(value)
        except ValueError:
            pass
        else:
            if empty and value == "":
                return b""
            if decoded and decoded.hex() == value and (length is None or len(decoded) == length):
                return decoded
    raise ValueError("Invalid membership key or payload encoding.")


def _field(data: dict[str, object], key: str) -> object:
    if key not in data:
        raise ValueError("Missing membership field.")
    return data[key]


def _binary_fields(data: dict[str, object], names: tuple[str, ...]) -> tuple[bytes, ...]:
    return tuple(_binary(_field(data, name)) for name in names)


def _roster(value: object) -> LeafRoster:
    return tuple(None if item is None else _string(item) for item in _array(value))


def _nodes(tree: RatchetTree) -> dict[int, TreeNode]:
    if tree.root is None:
        raise ValueError("Membership tree is empty.")
    pending = [tree.root]
    nodes: dict[int, TreeNode] = {}
    while pending:
        node = pending.pop()
        if node.node_index in nodes:
            raise ValueError("Invalid membership tree structure.")
        nodes[node.node_index] = node
        pending.extend(child for child in (node.left, node.right) if child is not None)
    return nodes


def _validate_state(state: ManagedGroupState, roster: LeafRoster) -> None:
    leaves = tuple(state.ratchet_tree.iter_leaves())
    keys = state.member_signing_keys
    active = [user_id for user_id in roster if user_id is not None]
    if (
        not roster or roster[0] is None or len(leaves) != len(roster) or len(keys) != len(roster)
        or len(active) != len(set(active)) or len(state.transcript_hash) != 32
        or not 0 <= state.own_leaf_index < len(roster) or roster[state.own_leaf_index] is None
    ):
        raise ValueError("Invalid applied membership roster.")
    for index, (leaf, user_id, key) in enumerate(zip(leaves, roster, keys, strict=True)):
        if leaf.node_index != 2 * index or not leaf.is_leaf():
            raise ValueError("Invalid membership leaf.")
        if user_id is None:
            if leaf.public_key or key is not None:
                raise ValueError("Vacant membership leaf has a key.")
        elif len(leaf.public_key) != 32 or key is None or len(key) != 32:
            raise ValueError("Occupied membership leaf lacks a valid key.")
    nodes = _nodes(state.ratchet_tree)
    own = leaves[state.own_leaf_index]
    path: set[int] = set()
    current: TreeNode | None = own
    while current is not None:
        if current.node_index in path:
            raise ValueError("Invalid membership tree path.")
        path.add(current.node_index)
        current = current.parent
    private = state.private_tree_keys_snapshot()
    if own.node_index not in private or not private.keys() <= path:
        raise ValueError("Invalid local membership keys.")
    for index, key in private.items():
        if index not in nodes or key.public_key().public_bytes_raw() != nodes[index].public_key:
            raise ValueError("Private key does not match the membership tree.")


def encode_state(state: ManagedGroupState, roster: LeafRoster) -> bytes:
    """Encode applied private state on this device. Never use as a wire payload."""
    secrets = state.epoch_secrets
    if state.epoch < 0 or secrets is None:
        raise ValueError("Missing epoch state.")
    _validate_state(state, roster)
    nodes = _nodes(state.ratchet_tree)
    canonical_tree = RatchetTree()
    for leaf in state.ratchet_tree.iter_leaves():
        _ = canonical_tree.insert_leaf(leaf.public_key)
    expected = _nodes(canonical_tree)
    if nodes.keys() != expected.keys():
        raise ValueError("Unsupported membership tree shape.")
    for index, node in nodes.items():
        counterpart = expected[index]
        actual_links = tuple(link.node_index if link else None for link in (node.parent, node.left, node.right))
        expected_links = tuple(
            link.node_index if link else None for link in (counterpart.parent, counterpart.left, counterpart.right)
        )
        if actual_links != expected_links or len(node.public_key) not in (0, 32):
            raise ValueError("Unsupported membership tree shape.")
    secret_values = (
        secrets.init_secret, secrets.encryption_secret, secrets.sender_data_secret,
        secrets.confirmation_key, secrets.membership_key,
    )
    if any(len(value) != 32 for value in secret_values):
        raise ValueError("Unsupported epoch secret size.")
    return _encode({
        "version": 2, "ratchets": [[i, r.chain_secret.hex(), r.next_generation] for i in range(len(roster))
                                    if (r := state.get_sender_ratchet(i)) is not None],
        "group_id": state.group_id, "title": state.title, "epoch": state.epoch,
        "own_leaf_index": state.own_leaf_index, "roster": roster,
        "transcript_hash": state.transcript_hash.hex(),
        "nodes": {str(i): node.public_key.hex() for i, node in nodes.items()},
        "private_keys": {str(i): key.private_bytes_raw().hex() for i, key in state.private_tree_keys_snapshot().items()},
        "signing_keys": [key.hex() if key is not None else None for key in state.member_signing_keys],
        "secrets": [value.hex() for value in secret_values],
    })


def decode_state(blob: bytes) -> tuple[ManagedGroupState, LeafRoster]:
    data = _document(blob, (1, 2))
    roster = _roster(_field(data, "roster"))
    nodes = _object(_field(data, "nodes"))
    tree = RatchetTree()
    for i in range(len(roster)):
        _ = tree.insert_leaf(_binary(_field(nodes, str(2 * i)), length=32, empty=True))
    reconstructed = _nodes(tree)
    if nodes.keys() != {str(i) for i in reconstructed}:
        raise ValueError("Invalid membership tree nodes.")
    for i, node in reconstructed.items():
        node.public_key = _binary(_field(nodes, str(i)), length=32, empty=True)

    stored_private = _object(_field(data, "private_keys"))
    if not stored_private.keys() <= nodes.keys():
        raise ValueError("Invalid private membership key index.")
    private = {
        i: X25519PrivateKey.from_private_bytes(_binary(stored_private[str(i)], length=32))
        for i in reconstructed if str(i) in stored_private
    }
    secrets = _array(_field(data, "secrets"))
    if len(secrets) != 5:
        raise ValueError("Invalid epoch secrets.")
    init, encryption, sender, confirmation, membership = (_binary(value, length=32) for value in secrets)
    epoch = _index(_field(data, "epoch"))
    if epoch == 0 and data["version"] == 1:
        raise ValueError("Invalid applied membership epoch.")
    state = ManagedGroupState(
        group_id=_string(data.get("group_id")), title=_string(data.get("title")), epoch=epoch,
        own_leaf_index=_index(data.get("own_leaf_index")), ratchet_tree=tree,
        _private_tree_keys=private, _epoch_secrets=EpochSecrets(init, encryption, sender, confirmation, membership),
        member_signing_keys=tuple(
            None if key is None else _binary(key, length=32) for key in _array(_field(data, "signing_keys"))
        ),
        transcript_hash=_binary(data.get("transcript_hash"), length=32),
    )
    _validate_state(state, roster)
    if data["version"] == 2:
        for value in _array(_field(data, "ratchets")):
            leaf, chain, generation = _array(value)
            i = _index(leaf)
            if i >= len(roster) or roster[i] is None or state.get_sender_ratchet(i) is not None:
                raise ValueError("Invalid sender ratchet leaf.")
            state.set_sender_ratchet(i, SenderRatchet(_binary(chain, length=32), _index(generation)))
    return state, roster


def encode_commit(commit: SignedCommit) -> bytes:
    proposal, = commit.proposals
    package = proposal.invitee
    return _encode({
        "version": 1, "group_id": commit.group_id, "epoch": commit.epoch,
        "sender": commit.sender_leaf_index, "action": proposal.action, "target": proposal.target_leaf_index,
        "package": None if package is None else {
            "id": package.package_id, "credential": package.credential.hex(),
            "init": package.init_public_key.hex(), "leaf": package.leaf_public_key.hex(),
            "signing": package.signing_public_key.hex(), "signature": package.signature.hex(),
        },
        "leaf": commit.update_path.leaf_public_key.hex(),
        "nodes": [
            {"index": node.node_index, "key": node.public_key.hex(),
             "encrypted": [[i, secret.hex()] for i, secret in node.encrypted_path_secrets.items()]}
            for node in commit.update_path.nodes
        ],
        "tag": commit.confirmation_tag.hex(), "signature": commit.signature.hex(),
    })


def decode_commit(blob: bytes) -> SignedCommit:
    data = _document(blob)
    group_id, epoch, sender = _string(data.get("group_id")), _index(data.get("epoch")), _index(data.get("sender"))
    action, stored = data.get("action"), data.get("package")
    package = None
    if stored is not None:
        public = _object(stored)
        credential, init, leaf, signing, signature = _binary_fields(public, ("credential", "init", "leaf", "signing", "signature"))
        package = PublicKeyPackage(_string(public.get("id")), credential, init, leaf, signing, signature)
    target = data.get("target")
    if action not in ("add", "remove", "rotate"):
        raise ValueError("Unsupported membership commit action.")
    proposal = Proposal(group_id, epoch, sender, action, package, None if target is None else _index(target))
    nodes: list[UpdatePathNode] = []
    for item in _array(data.get("nodes")):
        node = _object(item)
        encrypted: dict[int, bytes] = {}
        for entry in _array(node.get("encrypted")):
            pair = _array(entry)
            if len(pair) != 2 or _index(pair[0]) in encrypted:
                raise ValueError("Invalid encrypted path entries.")
            encrypted[_index(pair[0])] = _binary(pair[1])
        nodes.append(UpdatePathNode(_index(node.get("index")), _binary(node.get("key"), length=32), encrypted))
    return SignedCommit(
        group_id, epoch, sender, [proposal], UpdatePath(_binary(data.get("leaf"), length=32), nodes),
        _binary(data.get("tag"), length=32), _binary(data.get("signature"), length=64),
    )


def encode_welcome(welcome: Welcome) -> bytes:
    return _encode({
        "version": 1, "package_id": welcome.package_id, "secrets": welcome.encrypted_group_secrets.hex(),
        "info": welcome.encrypted_group_info.hex(),
    })


def decode_welcome(blob: bytes) -> Welcome:
    data = _document(blob)
    return Welcome(_string(data.get("package_id")), _binary(data.get("secrets")), _binary(data.get("info")))


def encode_publication(publication: MembershipPublication) -> bytes:
    return _encode({
        "version": 1, "group_id": publication.group_id, "epoch": publication.epoch, "roster": publication.roster,
        "invitation_id": str(publication.invitation_id) if publication.invitation_id is not None else None,
        "deliveries": [
            {"id": str(item.delivery_id), "recipient": item.recipient_user_id, "kind": item.kind,
             "payload": item.payload.hex()} for item in publication.deliveries
        ],
    })


def decode_publication(blob: bytes) -> MembershipPublication:
    data = _document(blob)
    items: list[MembershipArtifact] = []
    for value in _array(data.get("deliveries")):
        item = _object(value)
        kind = item.get("kind")
        if kind not in ("commit", "welcome", "removed", "rotation"):
            raise ValueError("Invalid membership delivery kind.")
        items.append(MembershipArtifact(
            UUID(_string(item.get("id"))), _string(item.get("recipient")), kind,
            _binary(item.get("payload"), empty=kind == "removed"),
        ))
    invitation = data.get("invitation_id")
    return MembershipPublication(
        _string(data.get("group_id")), _index(data.get("epoch")), _roster(data.get("roster")),
        UUID(_string(invitation)) if invitation is not None else None, tuple(items),
    )
