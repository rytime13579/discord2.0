import type { SignedCommit } from "../keyModels/protocols/commit.ts";
import type { Welcome } from "../keyModels/protocols/welcome.ts";
import type { ManagedGroupState } from "./managedGroupState.ts";

export interface AddMemberResult {
  commit: SignedCommit;
  welcome: Welcome;
  state: ManagedGroupState;
}
