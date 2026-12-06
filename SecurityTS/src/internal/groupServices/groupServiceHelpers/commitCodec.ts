import { bytesToHex } from "../../bytes.ts";
import type { Bytes } from "../../bytes.ts";
import { sha256 } from "../../crypto.ts";
import { encodePythonJson } from "../../pythonJson.ts";
import { requirePolicy } from "../../../models/groupModels/groupPolicy.ts";
import type { GroupPolicy } from "../../../models/groupModels/groupPolicy.ts";
import type { ManagedGroupState } from "../../../models/groupModels/managedGroupState.ts";
import { equalKeyPackages, PublicKeyPackage } from "../../../models/keyModels/keyPackage.ts";
import type { Commit } from "../../../models/keyModels/protocols/commit.ts";
import { requirePayload } from "../../../models/keyModels/protocols/proposal.ts";

export function genesisTranscriptHash(groupId: string, title: string, leafKey: Bytes, signingKey: Bytes, policy: GroupPolicy = "legacy"): Bytes {
  const fields = [groupId, title, bytesToHex(leafKey), bytesToHex(signingKey)];
  const genesis = requirePolicy(policy) === "equal-member" ? ["6200 genesis v2", ...fields, policy] : ["6200 genesis v1", ...fields];
  return sha256(encodePythonJson(genesis));
}

export function encodeContext(state: Pick<ManagedGroupState, "groupId" | "epoch" | "transcriptHash" | "policy">): Bytes {
  const fields = [state.groupId, state.epoch, bytesToHex(state.transcriptHash)];
  return encodePythonJson(requirePolicy(state.policy) === "equal-member" ? ["6200 commit v2", ...fields, state.policy] : ["6200 commit v1", ...fields]);
}

export function encodeBody(context: Bytes, commit: Commit, invitee?: PublicKeyPackage): Bytes {
  if (commit.proposals.length !== 1) throw new Error("A membership Commit requires exactly one proposal.");
  const proposal = commit.proposals[0]!;
  if (proposal.groupId !== commit.groupId || proposal.epoch !== commit.epoch || proposal.senderLeafIndex !== commit.senderLeafIndex) {
    throw new Error("Proposal group, epoch, or sender differs from the Commit.");
  }
  const payload = requirePayload(proposal);
  let fields: (string | number | readonly number[])[];
  if (payload instanceof PublicKeyPackage) {
    if (invitee !== undefined && !equalKeyPackages(invitee, payload)) {
      throw new Error("The invitee argument differs from the Add proposal.");
    }
    fields = [bytesToHex(payload.serializeUnsigned()), bytesToHex(payload.signature)];
  } else {
    if (invitee !== undefined) throw new Error("Only an Add Commit can carry an invitee argument.");
    fields = payload === null ? [] : [payload];
  }
  const path = commit.updatePath;
  const nodes = path.nodes.map((node) => [
    node.nodeIndex,
    bytesToHex(node.publicKey),
    Object.fromEntries(Array.from(node.encryptedPathSecrets, ([index, ciphertext]) => [String(index), bytesToHex(ciphertext)])),
  ] as const);
  return encodePythonJson([
    bytesToHex(context), commit.senderLeafIndex, proposal.action, ...fields, bytesToHex(path.leafPublicKey), nodes,
  ]);
}
