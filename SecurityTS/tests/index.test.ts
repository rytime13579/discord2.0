import assert from "node:assert/strict";
import { test } from "node:test";

test("loads the package entry point", async () => {
  const api = await import("discord2-security-ts");
  assert.deepEqual(Object.keys(api).sort(), [
    "ClientSecurity", "EPOCH_MESSAGE_LIMIT", "ManagedGroupState", "MissingSenderGeneration", "PrivateKeyPackage",
    "Proposal", "PublicKeyPackage", "RatchetTree", "SenderRatchet", "ServerSecurity", "TreeNode", "decodeEpochZero", "encodeEpochZero",
  ]);
});
