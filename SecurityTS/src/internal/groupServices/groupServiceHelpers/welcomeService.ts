import { bytesToHex, concatBytes, equalBytes, fromPythonHex, utf8 } from "../../bytes.ts";
import type { Bytes } from "../../bytes.ts";
import { InvalidSignature, sha256, signEd25519, verifyEd25519, x25519PublicKey } from "../../crypto.ts";
import { openHpke, sealHpke } from "../../hpke.ts";
import { encodePythonJson, isJsonObject, parsePythonJsonBytes } from "../../pythonJson.ts";
import { requirePolicy } from "../../../models/groupModels/groupPolicy.ts";
import type { GroupPolicy } from "../../../models/groupModels/groupPolicy.ts";
import { ManagedGroupState } from "../../../models/groupModels/managedGroupState.ts";
import { RatchetTree } from "../../../models/groupModels/ratchetTree.ts";
import type { TreeNode } from "../../../models/groupModels/ratchetTree.ts";
import type { PrivateKeyPackage, PublicKeyPackage } from "../../../models/keyModels/keyPackage.ts";
import type { Welcome } from "../../../models/keyModels/protocols/welcome.ts";
import type { User } from "../../../models/user.ts";
import type { TrustedIdentity } from "../keyServices/keyPackageService.ts";
import { deriveEpochSecrets } from "./epochKeySchedule.ts";

export function welcomeContext(packageId: string, part: "secrets" | "info"): Bytes {
  return encodePythonJson(["6200 welcome v1", packageId, part]);
}

function* parents(tree: RatchetTree): IterableIterator<TreeNode> {
  const pending = tree.root === null ? [] : [tree.root];
  while (pending.length) {
    const node = pending.pop()!;
    if (!node.isLeaf()) yield node;
    if (node.left !== null) pending.push(node.left);
    if (node.right !== null) pending.push(node.right);
  }
}

function validateSlots(signingKeys: readonly (Bytes | null)[], leaves: readonly Bytes[], policy: GroupPolicy): void {
  if (!leaves.length || signingKeys.length !== leaves.length) {
    throw new Error("Welcome roster and tree must have the same nonzero size.");
  }
  if (policy === "legacy" && signingKeys[0] === null) throw new Error("The founder's slot must be active.");
  const seen = new Set<string>();
  for (const [index, key] of signingKeys.entries()) {
    const leaf = leaves[index]!;
    if (key === null) {
      if (leaf.length) throw new Error("Vacant roster slot has a leaf key.");
    } else {
      if (key.length !== 32 || leaf.length !== 32) throw new Error("Active slot requires two 32-byte public keys.");
      const hex = bytesToHex(key);
      if (seen.has(hex)) throw new Error("Duplicate active signing key.");
      seen.add(hex);
    }
  }
}

function restoreTree(leaves: readonly Bytes[], parentKeys: unknown): RatchetTree {
  const tree = new RatchetTree();
  for (const leaf of leaves) tree.insertLeaf(leaf);
  const byIndex = new Map(Array.from(parents(tree), (node) => [String(node.nodeIndex), node]));
  if (!isJsonObject(parentKeys) || Object.keys(parentKeys).length !== byIndex.size
      || !Object.keys(parentKeys).every((key) => byIndex.has(key))) {
    throw new Error("Welcome parent indices do not match the tree.");
  }
  for (const [index, value] of Object.entries(parentKeys)) {
    const key = fromPythonHex(value);
    if (key.length !== 0 && key.length !== 32) throw new Error("Invalid Welcome parent key.");
    byIndex.get(index)!.publicKey = key;
  }
  return tree;
}

export function encodeWelcomeInfo(packageId: string, state: ManagedGroupState, seed: Bytes): Bytes {
  const leaves = Array.from(state.ratchetTree.iterLeaves(), (leaf) => leaf.publicKey);
  validateSlots(state.memberSigningKeys, leaves, state.policy);
  return encodePythonJson({
    package_id: packageId,
    group_id: state.groupId,
    title: state.title,
    epoch: state.epoch,
    sender_leaf_index: state.ownLeafIndex,
    leaf_index: leaves.length - 1,
    signing_keys: state.memberSigningKeys.map((key) => key === null ? null : bytesToHex(key)),
    leaves: leaves.map(bytesToHex),
    parents: Object.fromEntries(Array.from(parents(state.ratchetTree), (node) => [String(node.nodeIndex), bytesToHex(node.publicKey)])),
    transcript_hash: bytesToHex(state.transcriptHash),
    seed_hash: bytesToHex(sha256(seed)),
    ...(state.policy === "equal-member" ? { policy: state.policy } : {}),
  });
}

export interface WelcomeContext {
  readonly groupId: string;
  readonly epoch: number;
  readonly ownLeafIndex: number;
  readonly senderLeafIndex: number;
}

export class WelcomeService {
  async buildWelcome(inviter: User, invitee: PublicKeyPackage, state: ManagedGroupState, seed: Bytes): Promise<Welcome> {
    const body = encodeWelcomeInfo(invitee.packageId, state, seed);
    const signedInfo = concatBytes(signEd25519(inviter.signingSeed, body), body);
    return {
      packageId: invitee.packageId,
      encryptedGroupSecrets: await sealHpke(invitee.initPublicKey, welcomeContext(invitee.packageId, "secrets"), seed),
      encryptedGroupInfo: await sealHpke(invitee.initPublicKey, welcomeContext(invitee.packageId, "info"), signedInfo),
    };
  }

  async openWelcome(
    invitee: User, package_: PrivateKeyPackage, welcome: Welcome, inviter: TrustedIdentity, expected?: WelcomeContext,
  ): Promise<ManagedGroupState> {
    const { packageId } = welcome;
    if (package_.packageId !== packageId) throw new Error("Welcome does not match the supplied private package.");
    const signed = await openHpke(package_.initPrivateKey, welcomeContext(packageId, "info"), welcome.encryptedGroupInfo);
    const body = signed.slice(64);
    if (!verifyEd25519(inviter.signingPublicKey, signed.slice(0, 64), body)) throw new InvalidSignature("Invalid Welcome signature.");
    const info = parsePythonJsonBytes(body);
    if (!isJsonObject(info) || info.package_id !== packageId) throw new Error("Welcome package mismatch.");
    const policy = requirePolicy(Object.hasOwn(info, "policy") ? info.policy : "legacy");
    if (typeof info.group_id === "string" && invitee.groups.has(info.group_id)) throw new Error("Group already exists locally.");
    if (!Array.isArray(info.signing_keys) || !Array.isArray(info.leaves)) throw new Error("Welcome signing keys and leaves must be arrays.");
    let signingKeys: (Bytes | null)[];
    let leaves: Bytes[];
    let transcriptHash: Bytes;
    try {
      signingKeys = info.signing_keys.map((key: unknown) => key === null ? null : fromPythonHex(key));
      leaves = info.leaves.map(fromPythonHex);
      transcriptHash = fromPythonHex(info.transcript_hash);
    } catch (cause) {
      throw new Error("Invalid key or transcript encoding in Welcome.", { cause });
    }
    validateSlots(signingKeys, leaves, policy);

    const { epoch, leaf_index: ownIndex, sender_leaf_index: sender, group_id: groupId, title } = info;
    const signingKey = invitee.signingPublicKey;
    const ownLeafKey = x25519PublicKey(package_.leafPrivateKey);
    if (typeof groupId !== "string" || typeof title !== "string" || typeof epoch !== "number" || !Number.isSafeInteger(epoch) || epoch < 1
        || transcriptHash.length !== 32 || typeof ownIndex !== "number" || ownIndex !== leaves.length - 1
        || typeof sender !== "number" || !Number.isSafeInteger(sender) || sender < 0 || sender >= ownIndex
        || !signingKeys[sender] || !equalBytes(signingKeys[sender], inviter.signingPublicKey)
        || !signingKeys[ownIndex] || !equalBytes(signingKeys[ownIndex], signingKey)
        || !equalBytes(leaves[ownIndex]!, ownLeafKey)
        || (expected !== undefined && (groupId !== expected.groupId || epoch !== expected.epoch
          || ownIndex !== expected.ownLeafIndex || sender !== expected.senderLeafIndex))) {
      throw new Error("Welcome group state does not match the invite.");
    }

    const seed = await openHpke(package_.initPrivateKey, welcomeContext(packageId, "secrets"), welcome.encryptedGroupSecrets);
    if (seed.length !== 32 || typeof info.seed_hash !== "string"
        || !equalBytes(utf8(bytesToHex(sha256(seed))), utf8(info.seed_hash))) {
      throw new Error("Welcome epoch secret does not match the signed group info.");
    }
    const ratchetTree = restoreTree(leaves, info.parents);
    return new ManagedGroupState({
      groupId, title, epoch, ownLeafIndex: ownIndex, ratchetTree, transcriptHash, memberSigningKeys: signingKeys, policy,
      privateTreeKeys: new Map([[ratchetTree.getLeaf(ownIndex).nodeIndex, package_.leafPrivateKey]]),
      epochSecrets: deriveEpochSecrets(seed),
    });
  }
}
