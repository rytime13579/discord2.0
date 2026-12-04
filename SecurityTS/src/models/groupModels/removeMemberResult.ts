import type { SignedCommit } from "../keyModels/protocols/commit.ts";
import type { ManagedGroupState } from "./managedGroupState.ts";

export interface RemoveMemberResult {
  commit: SignedCommit;
  state: ManagedGroupState;
}
