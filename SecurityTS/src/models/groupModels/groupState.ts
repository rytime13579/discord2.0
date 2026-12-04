import type { Bytes } from "../../internal/bytes.ts";
import type { RatchetTree } from "./ratchetTree.ts";

export const EPOCH_MESSAGE_LIMIT = 7;
const hasRatchets = Symbol("hasRatchets");

export interface EpochSecrets {
  readonly initSecret: Bytes;
  readonly encryptionSecret: Bytes;
  readonly senderDataSecret: Bytes;
  readonly confirmationKey: Bytes;
  readonly membershipKey: Bytes;
}

export class SenderRatchet {
  #chainSecret: Bytes;
  nextGeneration: number;

  constructor(chainSecret: Bytes, nextGeneration = 0) {
    this.#chainSecret = new Uint8Array(chainSecret);
    this.nextGeneration = nextGeneration;
  }
  get chainSecret(): Bytes { return this.#chainSecret.slice(); }
}

export interface GroupStateFields {
  groupId: string;
  title: string;
  epoch: number;
  ownLeafIndex: number;
  ratchetTree: RatchetTree;
  privateTreeKeys?: Map<number, Bytes>;
  epochSecrets?: EpochSecrets | null;
  senderRatchets?: Map<number, SenderRatchet>;
}

export class GroupState {
  groupId: string;
  title: string;
  epoch: number;
  ownLeafIndex: number;
  ratchetTree: RatchetTree;
  #privateTreeKeys: Map<number, Bytes>;
  #epochSecrets: EpochSecrets | null;
  #senderRatchets: Map<number, SenderRatchet>;

  constructor(fields: GroupStateFields) {
    this.groupId = fields.groupId;
    this.title = fields.title;
    this.epoch = fields.epoch;
    this.ownLeafIndex = fields.ownLeafIndex;
    this.ratchetTree = fields.ratchetTree;
    this.#privateTreeKeys = new Map(fields.privateTreeKeys);
    this.#epochSecrets = fields.epochSecrets ?? null;
    this.#senderRatchets = new Map(fields.senderRatchets);
  }

  get epochSecrets(): EpochSecrets | null { return this.#epochSecrets; }

  privateTreeKeysSnapshot(): Map<number, Bytes> {
    return new Map(Array.from(this.#privateTreeKeys, ([node, key]) => [node, new Uint8Array(key)]));
  }

  get epochMessageCount(): number {
    let total = 0;
    for (const ratchet of this.#senderRatchets.values()) total += ratchet.nextGeneration;
    return total;
  }

  get rotationDue(): boolean { return this.epochMessageCount >= EPOCH_MESSAGE_LIMIT; }
  getSenderRatchet(leafIndex: number): SenderRatchet | undefined { return this.#senderRatchets.get(leafIndex); }
  setSenderRatchet(leafIndex: number, ratchet: SenderRatchet): void { this.#senderRatchets.set(leafIndex, ratchet); }

  [hasRatchets](): boolean { return this.#senderRatchets.size !== 0; }

  protected copyFieldsForMessage(): GroupStateFields {
    return {
      groupId: this.groupId,
      title: this.title,
      epoch: this.epoch,
      ownLeafIndex: this.ownLeafIndex,
      ratchetTree: this.ratchetTree,
      privateTreeKeys: this.#privateTreeKeys,
      epochSecrets: this.#epochSecrets,
      senderRatchets: new Map(Array.from(this.#senderRatchets, ([leaf, ratchet]) =>
        [leaf, new SenderRatchet(ratchet.chainSecret, ratchet.nextGeneration)])),
    };
  }
}

export function requireInitSecret(state: GroupState): Bytes {
  const secrets = state.epochSecrets;
  if (secrets === null) throw new Error("Current epoch secrets are missing.");
  return secrets.initSecret;
}

export function hasSenderRatchets(state: GroupState): boolean {
  return state[hasRatchets]();
}
