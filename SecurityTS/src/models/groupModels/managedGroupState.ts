import type { Bytes } from "../../internal/bytes.ts";
import { GroupState } from "./groupState.ts";
import type { GroupStateFields } from "./groupState.ts";

interface ManagedGroupStateFields extends GroupStateFields {
  memberSigningKeys?: readonly (Bytes | null)[];
  transcriptHash?: Bytes;
}

export class ManagedGroupState extends GroupState {
  memberSigningKeys: readonly (Bytes | null)[];
  transcriptHash: Bytes;

  constructor(fields: ManagedGroupStateFields) {
    super(fields);
    this.memberSigningKeys = fields.memberSigningKeys ?? [];
    this.transcriptHash = fields.transcriptHash ?? new Uint8Array();
  }

  requireActiveSigningKey(leafIndex: number): Bytes {
    const signingKey = this.memberSigningKeys[leafIndex];
    if (signingKey === undefined) throw new RangeError("Leaf index " + leafIndex + " is out of range.");
    const leaf = this.ratchetTree.getLeaf(leafIndex);
    if (!signingKey?.length || !leaf.publicKey.length) throw new Error("Leaf index " + leafIndex + " is vacant.");
    return signingKey;
  }

  /** @internal */
  copyForMessage(): ManagedGroupState {
    return new ManagedGroupState({
      ...this.copyFieldsForMessage(), memberSigningKeys: this.memberSigningKeys, transcriptHash: this.transcriptHash,
    });
  }
}
