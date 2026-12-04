import type { Bytes } from "../../../internal/bytes.ts";
import type { Proposal, UpdatePath } from "./proposal.ts";

export interface Commit {
  groupId: string;
  epoch: number;
  senderLeafIndex: number;
  proposals: Proposal[];
  updatePath: UpdatePath;
  confirmationTag: Bytes;
}

export interface SignedCommit extends Commit {
  signature: Bytes;
}
