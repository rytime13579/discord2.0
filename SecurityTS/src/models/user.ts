import type { Bytes } from "../internal/bytes.ts";
import { ed25519PublicKey, randomBytes } from "../internal/crypto.ts";
import type { GroupState } from "./groupModels/groupState.ts";
import type { PrivateKeyPackage } from "./keyModels/keyPackage.ts";

export class User {
  readonly userId: string;
  readonly displayName: string;
  #signingSeed: Bytes;
  readonly groups = new Map<string, GroupState>();
  readonly privatePackages = new Map<string, PrivateKeyPackage>();

  constructor(userId: string, displayName: string, signingSeed = randomBytes(32)) {
    if (signingSeed.length !== 32) throw new RangeError("Expected a 32-byte Ed25519 signing seed.");
    this.userId = userId;
    this.displayName = displayName;
    this.#signingSeed = new Uint8Array(signingSeed);
  }

  get signingSeed(): Bytes { return this.#signingSeed.slice(); }
  get signingPublicKey(): Bytes { return ed25519PublicKey(this.#signingSeed); }
}
