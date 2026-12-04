import { equalBytes } from "../../bytes.ts";
import type { Bytes } from "../../bytes.ts";
import { x25519PublicKey } from "../../crypto.ts";
import { encodePythonJson, isJsonObject, parsePythonJson } from "../../pythonJson.ts";
import type { GroupPolicy } from "../../../models/groupModels/groupPolicy.ts";
import { ManagedGroupState } from "../../../models/groupModels/managedGroupState.ts";
import { hasSenderRatchets } from "../../../models/groupModels/groupState.ts";
import { RatchetTree } from "../../../models/groupModels/ratchetTree.ts";
import { genesisTranscriptHash } from "./commitCodec.ts";

const FIELDS = [
  "version", "group_id", "title", "epoch", "own_leaf_index", "leaf_private_key",
  "epoch_secrets", "founder_signing_public_key", "transcript_hash",
];
const SECRET_FIELDS = ["init_secret", "encryption_secret", "sender_data_secret", "confirmation_key", "membership_key"];

function fixedBytes(value: unknown): Bytes {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new Error("Expected 32 bytes for epoch-zero key material or transcript hash.");
  }
  return value.slice();
}

function encodeBinary(value: Bytes): string {
  return btoa(String.fromCharCode(...fixedBytes(value)));
}

function decodeBinary(value: unknown): Bytes {
  if (typeof value === "string" && /^[A-Za-z0-9+/]{43}=$/.test(value)) {
    const decoded = Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
    if (encodeBinary(decoded) === value) return decoded;
  }
  throw new Error("Invalid binary field in epoch-zero snapshot.");
}

function fields(value: unknown, required: readonly string[]): Record<string, unknown> {
  if (isJsonObject(value) && Object.keys(value).length === required.length && required.every((key) => Object.hasOwn(value, key))) {
    return value;
  }
  throw new Error("Invalid fields in epoch-zero snapshot.");
}

function checkScope(epoch: unknown, ownLeafIndex: unknown): void {
  if (epoch !== 0 || ownLeafIndex !== 0) {
    throw new Error("Epoch-zero snapshots require the founder at leaf 0 in epoch 0.");
  }
}

function checkGenesis(groupId: string, title: string, leaf: Bytes, key: Bytes, transcript: Bytes, policy: GroupPolicy): void {
  if (!equalBytes(fixedBytes(transcript), genesisTranscriptHash(groupId, title, leaf, key, policy))) {
    throw new Error("Epoch-zero genesis transcript hash mismatch.");
  }
}

export function encodeEpochZero(state: ManagedGroupState): Bytes {
  checkScope(state.epoch, state.ownLeafIndex);
  if (hasSenderRatchets(state)) throw new Error("Epoch-zero snapshots cannot include sender ratchet progress.");
  const secrets = state.epochSecrets;
  if (secrets === null) throw new Error("Epoch-zero snapshots require initialized epoch secrets.");
  const leaves = [...state.ratchetTree.iterLeaves()];
  if (leaves.length !== 1) throw new Error("Epoch-zero snapshots require a single founder leaf.");
  const leaf = leaves[0]!;
  if (state.ratchetTree.root !== leaf || leaf.nodeIndex !== 0 || leaf.parent !== null || !leaf.isLeaf() || !leaf.publicKey.length) {
    throw new Error("Epoch-zero snapshots require an occupied founder leaf as the root.");
  }
  const privateKeys = state.privateTreeKeysSnapshot();
  const privateKey = privateKeys.get(0);
  if (privateKeys.size !== 1 || privateKey === undefined) {
    throw new Error("Epoch-zero snapshots require exactly the founder's private leaf key.");
  }
  if (!equalBytes(x25519PublicKey(privateKey), leaf.publicKey)) {
    throw new Error("The founder's private leaf key does not match the tree.");
  }
  if (state.memberSigningKeys.length !== 1) throw new Error("Epoch-zero snapshots require a single founder signing key.");
  const signingKey = fixedBytes(state.requireActiveSigningKey(0));
  checkGenesis(state.groupId, state.title, leaf.publicKey, signingKey, state.transcriptHash, state.policy);
  return encodePythonJson({
    version: state.policy === "equal-member" ? 2 : 1,
    group_id: state.groupId,
    title: state.title,
    epoch: state.epoch,
    own_leaf_index: state.ownLeafIndex,
    leaf_private_key: encodeBinary(privateKey),
    epoch_secrets: {
      init_secret: encodeBinary(secrets.initSecret),
      encryption_secret: encodeBinary(secrets.encryptionSecret),
      sender_data_secret: encodeBinary(secrets.senderDataSecret),
      confirmation_key: encodeBinary(secrets.confirmationKey),
      membership_key: encodeBinary(secrets.membershipKey),
    },
    founder_signing_public_key: encodeBinary(signingKey),
    transcript_hash: encodeBinary(state.transcriptHash),
    ...(state.policy === "equal-member" ? { policy: state.policy } : {}),
  });
}

export function decodeEpochZero(snapshot: Bytes, expectedSigningPublicKey: Bytes): ManagedGroupState {
  let parsed: unknown;
  try {
    parsed = parsePythonJson(snapshot, true);
  } catch {
    throw new Error("Invalid UTF-8 JSON in epoch-zero snapshot.");
  }
  if (!isJsonObject(parsed)) throw new Error("Invalid fields in epoch-zero snapshot.");
  const version = parsed.version;
  if (typeof version !== "bigint" && (typeof version !== "number" || !Number.isInteger(version))) {
    throw new Error("Missing or invalid epoch-zero snapshot version.");
  }
  if (version !== 1 && version !== 2) throw new Error("Unsupported epoch-zero snapshot version.");
  const document = fields(parsed, version === 2 ? [...FIELDS, "policy"] : FIELDS);
  if (version === 2 && document.policy !== "equal-member") throw new Error("Unsupported group policy for epoch-zero snapshot.");
  const policy: GroupPolicy = version === 2 ? "equal-member" : "legacy";
  checkScope(document.epoch, document.own_leaf_index);
  const groupId = document.group_id;
  const title = document.title;
  if (typeof groupId !== "string" || typeof title !== "string") {
    throw new Error("Invalid group ID or title in epoch-zero snapshot.");
  }
  const signingKey = decodeBinary(document.founder_signing_public_key);
  if (!equalBytes(signingKey, fixedBytes(expectedSigningPublicKey))) {
    throw new Error("Epoch-zero founder signing key does not match the account.");
  }
  const privateKey = decodeBinary(document.leaf_private_key);
  const leafPublicKey = x25519PublicKey(privateKey);
  const transcriptHash = decodeBinary(document.transcript_hash);
  checkGenesis(groupId, title, leafPublicKey, signingKey, transcriptHash, policy);
  const saved = fields(document.epoch_secrets, SECRET_FIELDS);
  const epochSecrets = {
    initSecret: decodeBinary(saved.init_secret),
    encryptionSecret: decodeBinary(saved.encryption_secret),
    senderDataSecret: decodeBinary(saved.sender_data_secret),
    confirmationKey: decodeBinary(saved.confirmation_key),
    membershipKey: decodeBinary(saved.membership_key),
  };
  const ratchetTree = new RatchetTree();
  ratchetTree.insertLeaf(leafPublicKey);
  return new ManagedGroupState({
    groupId, title, epoch: 0, ownLeafIndex: 0, ratchetTree, privateTreeKeys: new Map([[0, privateKey]]),
    epochSecrets, memberSigningKeys: [signingKey], transcriptHash, policy,
  });
}
