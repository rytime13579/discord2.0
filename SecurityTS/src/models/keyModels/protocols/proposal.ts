import type { Bytes } from "../../../internal/bytes.ts";
import { PublicKeyPackage } from "../keyPackage.ts";

export class Proposal {
  groupId: string;
  epoch: number;
  senderLeafIndex: number;
  action: string;
  invitee: PublicKeyPackage | null;
  targetLeafIndex: number | readonly number[] | null;

  constructor(
    groupId: string, epoch: number, senderLeafIndex: number, action: string,
    invitee: PublicKeyPackage | null = null, targetLeafIndex: number | readonly number[] | null = null,
  ) {
    this.groupId = groupId;
    this.epoch = epoch;
    this.senderLeafIndex = senderLeafIndex;
    this.action = action;
    this.invitee = invitee;
    this.targetLeafIndex = targetLeafIndex;
    requirePayload(this);
  }
}

export function removalTargets(target: Proposal["targetLeafIndex"]): readonly number[] {
  return typeof target === "number" ? [target] : target ?? [];
}

export function requirePayload(proposal: Proposal): PublicKeyPackage | number | readonly number[] | null {
  switch (proposal.action) {
    case "add":
      if (!(proposal.invitee instanceof PublicKeyPackage)) throw new Error("An Add proposal requires an invitee package.");
      if (proposal.targetLeafIndex !== null) throw new Error("An Add proposal cannot carry a target leaf index.");
      return proposal.invitee;
    case "remove": {
      if (proposal.invitee !== null) throw new Error("A Remove proposal cannot carry an invitee package.");
      const target = proposal.targetLeafIndex;
      const targets = removalTargets(target);
      if (!targets.length || targets.some((leaf, i) => !Number.isSafeInteger(leaf) || leaf < 0
          || (i > 0 && leaf <= targets[i - 1]!)) || (typeof target !== "number" && targets.length < 2)) {
        throw new Error("A Remove proposal requires ordered, distinct nonnegative leaf indices.");
      }
      return target;
    }
    case "rotate":
      if (proposal.invitee !== null || proposal.targetLeafIndex !== null) {
        throw new Error("A Rotate proposal cannot carry a membership payload.");
      }
      return null;
    default:
      throw new Error("Unknown proposal action: " + proposal.action + ".");
  }
}

export interface UpdatePath {
  leafPublicKey: Bytes;
  nodes: UpdatePathNode[];
}

export interface UpdatePathNode {
  nodeIndex: number;
  publicKey: Bytes;
  encryptedPathSecrets: Map<number, Bytes>;
}
