import type { Bytes } from "../../internal/bytes.ts";
import { requirePolicy } from "./groupPolicy.ts";
import type { GroupPolicy } from "./groupPolicy.ts";
import { GroupState } from "./groupState.ts";
import type { GroupStateFields } from "./groupState.ts";
import { copyTree } from "./ratchetTree.ts";

const copyState = Symbol("copyState");

interface ManagedGroupStateFields extends GroupStateFields {
  memberSigningKeys?: readonly (Bytes | null)[];
  transcriptHash?: Bytes;
  policy?: GroupPolicy;
}

export class ManagedGroupState extends GroupState {
  memberSigningKeys: readonly (Bytes | null)[];
  transcriptHash: Bytes;
  readonly policy: GroupPolicy;

  constructor(fields: ManagedGroupStateFields) {
    super(fields);
    this.memberSigningKeys = fields.memberSigningKeys ?? [];
    this.transcriptHash = fields.transcriptHash ?? new Uint8Array();
    this.policy = requirePolicy(fields.policy === undefined ? "legacy" : fields.policy);
  }

  requireActiveSigningKey(leafIndex: number): Bytes {
    if (!Number.isSafeInteger(leafIndex)) throw new RangeError("Invalid leaf index.");
    const signingKey = this.memberSigningKeys[leafIndex];
    if (signingKey === undefined) throw new RangeError("Leaf index " + leafIndex + " is out of range.");
    const leaf = this.ratchetTree.getLeaf(leafIndex);
    if (!signingKey?.length || !leaf.publicKey.length) throw new Error("Leaf index " + leafIndex + " is vacant.");
    return signingKey;
  }

  [copyState](forMembership: boolean): ManagedGroupState {
    const fields = this.copyFieldsForMessage();
    const secrets = this.epochSecrets;
    if (forMembership) {
      fields.ratchetTree = copyTree(this.ratchetTree);
      fields.privateTreeKeys = this.privateTreeKeysSnapshot();
      fields.epochSecrets = secrets === null ? null : {
        initSecret: new Uint8Array(secrets.initSecret),
        encryptionSecret: new Uint8Array(secrets.encryptionSecret),
        senderDataSecret: new Uint8Array(secrets.senderDataSecret),
        confirmationKey: new Uint8Array(secrets.confirmationKey),
        membershipKey: new Uint8Array(secrets.membershipKey),
      };
    }
    return new ManagedGroupState({
      ...fields,
      memberSigningKeys: forMembership ? this.memberSigningKeys.map((key) => key === null ? null : new Uint8Array(key)) : this.memberSigningKeys,
      transcriptHash: forMembership ? new Uint8Array(this.transcriptHash) : this.transcriptHash,
      policy: this.policy,
    });
  }
}

export function copyForMessage(state: ManagedGroupState): ManagedGroupState {
  return state[copyState](false);
}

export function copyForMembership(state: ManagedGroupState): ManagedGroupState {
  return state[copyState](true);
}
