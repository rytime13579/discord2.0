import { concatBytes, utf8 } from "../../bytes.ts";
import type { Bytes } from "../../bytes.ts";
import { expandSha256, hkdfSha256, sha256 } from "../../crypto.ts";
import type { EpochSecrets } from "../../../models/groupModels/groupState.ts";

export function deriveNextSeed(initSecret: Bytes, commitSecret: Bytes, commitBody: Bytes): Bytes {
  return hkdfSha256(commitSecret, initSecret, concatBytes(utf8("6200 epoch transition v1/"), sha256(commitBody)), 32);
}

export function deriveEpochSecrets(seed: Bytes): EpochSecrets {
  const expand = (label: string) => expandSha256(seed, utf8("6200 epoch v1/" + label), 32);
  return {
    initSecret: expand("init"),
    encryptionSecret: expand("encryption"),
    senderDataSecret: expand("sender-data"),
    confirmationKey: expand("confirmation"),
    membershipKey: expand("membership"),
  };
}
