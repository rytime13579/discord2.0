import type { Bytes } from "../../../internal/bytes.ts";

export interface Welcome {
  packageId: string;
  encryptedGroupSecrets: Bytes;
  encryptedGroupInfo: Bytes;
}
