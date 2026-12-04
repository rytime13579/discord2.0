import { concatBytes, equalBytes, uint32, utf8 } from "../../bytes.ts";
import type { Bytes } from "../../bytes.ts";
import { expandSha256, generateX25519PrivateKey, randomBytes, x25519PublicKey } from "../../crypto.ts";
import { openHpke, sealHpke } from "../../hpke.ts";
import type { GroupState } from "../../../models/groupModels/groupState.ts";
import type { RatchetTree, TreeNode } from "../../../models/groupModels/ratchetTree.ts";
import type { UpdatePath, UpdatePathNode } from "../../../models/keyModels/protocols/proposal.ts";

export function expandTreeSecret(secret: Bytes, label: "path" | "node" | "commit"): Bytes {
  return expandSha256(secret, utf8("6200 tree update v1/" + label), 32);
}

export function treeHpkeInfo(context: Bytes, parentIndex: number, recipientIndex: number): Bytes {
  return concatBytes(utf8("6200 tree update v1/hpke"), uint32(parentIndex), uint32(recipientIndex), context);
}

export interface TreeUpdateSecrets {
  commitSecret: Bytes;
  privateTreeKeys: Map<number, Bytes>;
}

interface BuiltUpdate {
  updatePath: UpdatePath;
  secrets: TreeUpdateSecrets;
}

function* leaves(node: TreeNode | null): IterableIterator<TreeNode> {
  if (node === null) return;
  if (node.isLeaf()) yield node;
  else {
    yield* leaves(node.left);
    yield* leaves(node.right);
  }
}

function pathSteps(state: GroupState, tree: RatchetTree, sender: number): [TreeNode, Map<number, Bytes>][] {
  const oldKeys = new Map(Array.from(state.ratchetTree.iterLeaves(), (leaf) => [leaf.nodeIndex, leaf.publicKey]));
  let node = tree.getLeaf(sender);
  const oldKey = oldKeys.get(node.nodeIndex);
  if (!node.publicKey.length || !oldKey || !equalBytes(oldKey, node.publicKey)) {
    throw new Error("The committer must be an existing member.");
  }
  const steps: [TreeNode, Map<number, Bytes>][] = [];
  while (node.parent !== null) {
    const parent: TreeNode = node.parent;
    const sibling = parent.left === node ? parent.right : parent.left;
    const recipients = new Map<number, Bytes>();
    for (const leaf of leaves(sibling)) {
      const previous = oldKeys.get(leaf.nodeIndex);
      if (leaf.publicKey.length && previous && equalBytes(leaf.publicKey, previous)) {
        recipients.set(leaf.nodeIndex, leaf.publicKey);
      }
    }
    steps.push([parent, recipients]);
    node = parent;
  }
  return steps;
}

export class TreeKeyService {
  async buildUpdate(state: GroupState, nextTree: RatchetTree, context: Bytes): Promise<BuiltUpdate> {
    const sender = nextTree.getLeaf(state.ownLeafIndex);
    const steps = pathSteps(state, nextTree, state.ownLeafIndex);
    const leafKey = generateX25519PrivateKey();
    const privateTreeKeys = new Map([[sender.nodeIndex, leafKey]]);
    const nodes: UpdatePathNode[] = [];
    let secret = randomBytes(32);
    for (const [parent, recipients] of steps) {
      const nodeKey = expandTreeSecret(secret, "node");
      privateTreeKeys.set(parent.nodeIndex, nodeKey);
      const encryptedPathSecrets = new Map<number, Bytes>();
      for (const [index, publicKey] of recipients) {
        const info = treeHpkeInfo(context, parent.nodeIndex, index);
        encryptedPathSecrets.set(index, await sealHpke(publicKey, info, secret));
      }
      nodes.push({ nodeIndex: parent.nodeIndex, publicKey: x25519PublicKey(nodeKey), encryptedPathSecrets });
      secret = expandTreeSecret(secret, "path");
    }
    return {
      updatePath: { leafPublicKey: x25519PublicKey(leafKey), nodes },
      secrets: { commitSecret: expandTreeSecret(secret, "commit"), privateTreeKeys },
    };
  }

  async processUpdates(state: GroupState, nextTree: RatchetTree, sender: number, path: UpdatePath, context: Bytes): Promise<TreeUpdateSecrets> {
    if (sender === state.ownLeafIndex) throw new Error("Use build_update's result for the local commit.");
    const steps = pathSteps(state, nextTree, sender);
    if (path.leafPublicKey.length !== 32 || path.nodes.length !== steps.length) throw new Error("Invalid update-path shape.");
    const recipient = state.ratchetTree.getLeaf(state.ownLeafIndex);
    const staged = nextTree.getLeaf(state.ownLeafIndex);
    if (!staged.publicKey.length || !equalBytes(staged.publicKey, recipient.publicKey)) {
      throw new Error("The local member is not active in the staged tree.");
    }
    const recipientKey = state.privateTreeKeysSnapshot().get(recipient.nodeIndex);
    if (recipientKey === undefined) throw new Error("The local leaf private key is missing.");
    const privateTreeKeys = new Map<number, Bytes>();
    let secret: Bytes | undefined;
    for (const [index, [parent, recipients]] of steps.entries()) {
      const update = path.nodes[index]!;
      if (update.nodeIndex !== parent.nodeIndex || update.publicKey.length !== 32
          || update.encryptedPathSecrets.size !== recipients.size
          || !Array.from(recipients.keys()).every((key) => update.encryptedPathSecrets.has(key))) {
        throw new Error("Update path does not match the expected tree.");
      }
      if (recipients.has(recipient.nodeIndex)) {
        const info = treeHpkeInfo(context, parent.nodeIndex, recipient.nodeIndex);
        secret = await openHpke(recipientKey, info, update.encryptedPathSecrets.get(recipient.nodeIndex)!);
        if (secret.length !== 32) throw new Error("Invalid path secret length.");
      }
      if (secret !== undefined) {
        const nodeKey = expandTreeSecret(secret, "node");
        if (!equalBytes(x25519PublicKey(nodeKey), update.publicKey)) {
          throw new Error("Derived public key does not match the update.");
        }
        privateTreeKeys.set(parent.nodeIndex, nodeKey);
        secret = expandTreeSecret(secret, "path");
      }
    }
    if (secret === undefined) throw new Error("The update path has no secret for this member.");
    return { commitSecret: expandTreeSecret(secret, "commit"), privateTreeKeys };
  }
}
