import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { decodeUtf8, utf8 } from "../src/internal/bytes.ts";
import { generateX25519PrivateKey, x25519PublicKey } from "../src/internal/crypto.ts";
import { GroupService } from "../src/internal/groupServices/groupService.ts";
import { decodeEpochZero, encodeEpochZero } from "../src/internal/groupServices/groupServiceHelpers/groupStateCodec.ts";
import { generatePackages } from "../src/internal/groupServices/keyServices/keyPackageService.ts";
import { MessageService } from "../src/internal/messageServices/messageService.ts";
import { EPOCH_MESSAGE_LIMIT, hasSenderRatchets, SenderRatchet } from "../src/models/groupModels/groupState.ts";
import type { ManagedGroupState } from "../src/models/groupModels/managedGroupState.ts";
import { blankLeaf, RatchetTree } from "../src/models/groupModels/ratchetTree.ts";
import { User } from "../src/models/user.ts";
import { identity, replaceState } from "./protocolServices.ts";
import type { StateFields } from "./protocolServices.ts";
import { groupState, hex, vector } from "./vectors.ts";

function founder() {
  const user = new User("alice", "Alice");
  const groups = new GroupService();
  return { user, groups, original: groups.createGroup(user, vector.title) };
}

function document(state: ManagedGroupState): Record<string, unknown> {
  return JSON.parse(decodeUtf8(encodeEpochZero(state))) as Record<string, unknown>;
}

test("round trip preserves exact founder state", () => {
  const { user, original } = founder();
  const snapshot = encodeEpochZero(original);
  const restored = decodeEpochZero(snapshot, user.signingPublicKey);
  assert.deepEqual([restored.groupId, restored.title], [original.groupId, vector.title]);
  assert.deepEqual([restored.epoch, restored.ownLeafIndex], [0, 0]);
  assert.equal(restored.policy, "equal-member");
  assert.deepEqual(restored.memberSigningKeys, original.memberSigningKeys);
  assert.deepEqual(restored.memberSigningKeys, [user.signingPublicKey]);
  assert.deepEqual(restored.transcriptHash, original.transcriptHash);
  assert.equal(hasSenderRatchets(restored), false);
  assert.equal(restored.epochMessageCount, 0);
  assert.equal(restored.rotationDue, false);
  const originalLeaves = [...original.ratchetTree.iterLeaves()];
  const restoredLeaves = [...restored.ratchetTree.iterLeaves()];
  assert.equal(originalLeaves.length, 1);
  assert.equal(restoredLeaves.length, 1);
  const leaf = restoredLeaves[0]!;
  assert.equal(leaf, restored.ratchetTree.root);
  assert.equal(leaf.nodeIndex, 0);
  assert.equal(leaf.parent, null);
  assert.equal(leaf.isLeaf(), true);
  assert.deepEqual(leaf.publicKey, originalLeaves[0]!.publicKey);
  const keys = restored.privateTreeKeysSnapshot();
  assert.deepEqual([...keys.keys()], [0]);
  assert.deepEqual(keys.get(0), original.privateTreeKeysSnapshot().get(0));
  assert.deepEqual(x25519PublicKey(keys.get(0)!), leaf.publicKey);
  assert.notEqual(original.epochSecrets, null);
  assert.notEqual(restored.epochSecrets, null);
  assert.deepEqual(restored.epochSecrets, original.epochSecrets);
  assert.deepEqual(encodeEpochZero(restored), snapshot);

  const expectedGenesis = '["6200 genesis v2",' + JSON.stringify(original.groupId)
    + ',"\\u00c9tude, \\"6200\\" \\ud83d\\udd11","' + Buffer.from(leaf.publicKey).toString("hex") + '","'
    + Buffer.from(user.signingPublicKey).toString("hex") + '","equal-member"]';
  assert.deepEqual(restored.transcriptHash, new Uint8Array(createHash("sha256").update(expectedGenesis).digest()));
});

test("matches the Python epoch-zero snapshot bytes in both directions", () => {
  const snapshot = hex(vector.snapshot);
  assert.deepEqual(encodeEpochZero(groupState(0)), snapshot);
  const restored = decodeEpochZero(snapshot, hex(vector.aliceSigning));
  assert.equal(restored.policy, "legacy");
  assert.deepEqual(restored.privateTreeKeysSnapshot().get(0), hex(vector.aliceLeaf));
  assert.deepEqual(encodeEpochZero(restored), snapshot);
});

test("snapshot cannot downgrade policy", () => {
  const { user, original } = founder();
  const fields = document(original);
  delete fields.policy;
  fields.version = 1;
  assert.throws(() => decodeEpochZero(utf8(JSON.stringify(fields)), user.signingPublicKey), /genesis transcript hash mismatch/);
});

test("restored founder can add first member", async () => {
  const { user, groups, original } = founder();
  const restored = decodeEpochZero(encodeEpochZero(original), user.signingPublicKey);
  const invitee = new User("bob", "Bob");
  const [package_] = generatePackages(invitee, utf8("bob"), 1);
  const result = await groups.addMember(user, restored, package_!, identity(invitee));
  const joined = await groups.acceptWelcome(invitee, result.welcome, identity(user));
  assert.equal(joined.groupId, restored.groupId);
  assert.equal(joined.epoch, 1);
  assert.equal(result.state.epoch, 1);
  const messages = new MessageService();
  assert.equal(messages.decrypt(joined, messages.encrypt(user, result.state, "Welcome")), "Welcome");
});

test("encode rejects sender progress even at epoch zero", () => {
  const { user, original } = founder();
  new MessageService().encrypt(user, original, "Epoch-zero message");
  assert.equal(original.epoch, 0);
  assert.equal(original.epochMessageCount, 1);
  assert.throws(() => encodeEpochZero(original), /sender ratchet progress/);
});

test("encode rejects a ratchet entry with zero messages", () => {
  const { original } = founder();
  original.setSenderRatchet(0, new SenderRatchet(new Uint8Array(32)));
  assert.equal(original.epochMessageCount, 0);
  assert.throws(() => encodeEpochZero(original), /sender ratchet progress/);
});

test("restored founder can rotate after seven messages", async () => {
  const { user, original, groups } = founder();
  const state = decodeEpochZero(encodeEpochZero(original), user.signingPublicKey);
  const messages = new MessageService();
  await assert.rejects(groups.rotateEpoch(user, state), /limit has not been reached/);
  assert.equal(EPOCH_MESSAGE_LIMIT, 7);
  for (let number = 1; number <= EPOCH_MESSAGE_LIMIT; number++) {
    assert.equal(messages.encrypt(user, state, String(number)).epoch, 0);
    assert.equal(state.epochMessageCount, number);
    assert.equal(state.rotationDue, number === EPOCH_MESSAGE_LIMIT);
  }
  assert.throws(() => messages.encrypt(user, state, "Before rotation"), /rotation required/);
  const result = await groups.rotateEpoch(user, state);
  assert.equal(result.commit.proposals[0]!.action, "rotate");
  assert.equal(result.state.epoch, 1);
  assert.equal(result.state.epochMessageCount, 0);
  assert.equal(hasSenderRatchets(result.state), false);
  assert.throws(() => encodeEpochZero(result.state), /founder at leaf 0 in epoch 0/);
  assert.equal(messages.encrypt(user, result.state, "After rotation").epoch, 1);
});

test("encode rejects inconsistent founder state", () => {
  const { original } = founder();
  const cases: [Partial<StateFields>, RegExp][] = [
    [{ epoch: 1 }, /founder at leaf 0 in epoch 0/],
    [{ ownLeafIndex: 1 }, /founder at leaf 0 in epoch 0/],
    [{ epochSecrets: null }, /initialized epoch secrets/],
    [{ ratchetTree: new RatchetTree() }, /single founder leaf/],
    [{ privateTreeKeys: new Map() }, /exactly the founder/],
    [{ privateTreeKeys: new Map([[0, generateX25519PrivateKey()]]) }, /does not match the tree/],
    [{ memberSigningKeys: [] }, /single founder signing key/],
    [{ transcriptHash: new Uint8Array(32) }, /transcript hash mismatch/],
  ];
  for (const [fields, message] of cases) {
    assert.throws(() => encodeEpochZero(replaceState(original, fields)), message);
  }
  const tree = original.ratchetTree;
  const leafKey = tree.getLeaf(0).publicKey;
  blankLeaf(tree, 0);
  assert.throws(() => encodeEpochZero(original), /occupied founder leaf/);
  tree.insertLeaf(leafKey);
  assert.throws(() => encodeEpochZero(original), /single founder leaf/);
});

const invalidFields: [string, unknown, RegExp, string][] = [
  ["version", 3, /Unsupported/, "unsupported version 3"],
  ["policy", "legacy", /Unsupported group policy/, "unknown policy for version 2"],
  ["version", true, /invalid epoch-zero snapshot version/, "boolean version"],
  ["epoch", 1, /founder at leaf 0 in epoch 0/, "nonzero epoch"],
  ["epoch", false, /founder at leaf 0 in epoch 0/, "boolean epoch"],
  ["own_leaf_index", 1, /founder at leaf 0 in epoch 0/, "nonzero founder leaf"],
  ["group_id", 7, /Invalid group ID or title/, "numeric group ID"],
  ["title", "tampered title", /transcript hash mismatch/, "tampered title"],
  ["leaf_private_key", "invalid base64!", /Invalid binary/, "invalid base64 leaf key"],
  ["founder_signing_public_key", "AA==", /Invalid binary/, "short signing key"],
  ["transcript_hash", Buffer.alloc(32).toString("base64"), /transcript hash mismatch/, "incorrect 32-byte transcript hash"],
  ["epoch_secrets", { init_secret: "AA==" }, /Invalid fields/, "incomplete epoch secrets"],
  ["sender_ratchets", {}, /Invalid fields/, "unexpected sender ratchet field"],
];
for (const [field, value, message, name] of invalidFields) {
  test("decode rejects invalid snapshot fields (" + name + ")", () => {
    const { user, original } = founder();
    const fields = document(original);
    fields[field] = value;
    assert.throws(() => decodeEpochZero(utf8(JSON.stringify(fields)), user.signingPublicKey), message);
  });
}

test("decode rejects missing field and invalid epoch secret", () => {
  const { user, original } = founder();
  const missingTitle = document(original);
  delete missingTitle.title;
  assert.throws(() => decodeEpochZero(utf8(JSON.stringify(missingTitle)), user.signingPublicKey), /Invalid fields/);
  const invalidSecret = document(original);
  (invalidSecret.epoch_secrets as Record<string, unknown>).confirmation_key = "AA==";
  assert.throws(() => decodeEpochZero(utf8(JSON.stringify(invalidSecret)), user.signingPublicKey), /Invalid binary/);
});

for (const [name, input] of [
  ["invalid UTF-8 byte", new Uint8Array([0xff])], ["non-JSON text", utf8("not JSON")],
  ["duplicate version key", utf8('{"version":1,"version":1}')],
] as const) {
  test("invalid json does not leak input (" + name + ")", () => {
    const { user } = founder();
    assert.throws(() => decodeEpochZero(input, user.signingPublicKey),
      (error) => error instanceof Error && /Invalid UTF-8 JSON/.test(error.message) && error.cause === undefined);
  });
}

test("decode rejects another accounts signing key", () => {
  const { original } = founder();
  assert.throws(() => decodeEpochZero(encodeEpochZero(original), new User("bob", "Bob").signingPublicKey),
    /signing key does not match the account/);
});

test("decode rejects fractional numeric tokens even when JavaScript would round them to integers", () => {
  const snapshot = decodeUtf8(hex(vector.snapshot));
  assert.throws(() => decodeEpochZero(utf8(snapshot.replace('"version":1', '"version":1.0')), hex(vector.aliceSigning)),
    /invalid epoch-zero snapshot version/);
  assert.throws(() => decodeEpochZero(utf8(snapshot.replace('"epoch":0', '"epoch":0e0')), hex(vector.aliceSigning)),
    /founder at leaf 0 in epoch 0/);
});
