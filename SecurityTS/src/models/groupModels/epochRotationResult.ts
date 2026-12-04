import type { SignedCommit } from "../keyModels/protocols/commit.ts";
import type { ManagedGroupState } from "./managedGroupState.ts";

export interface EpochRotationResult {
  commit: SignedCommit;
  state: ManagedGroupState;
}
