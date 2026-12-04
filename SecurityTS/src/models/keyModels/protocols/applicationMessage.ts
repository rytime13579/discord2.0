import type { Bytes } from "../../../internal/bytes.ts";

export interface ApplicationMessage {
  groupId: string;
  epoch: number;
  encryptedSenderData: Bytes;
  ciphertext: Bytes;
}
