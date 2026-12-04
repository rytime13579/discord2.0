import assert from "node:assert/strict";
import { test } from "node:test";
import { ClientSecurity, ServerSecurity } from "discord2-security-ts";
import type { StagedCommit } from "discord2-security-ts";
import { concatBytes, utf8 } from "../src/internal/bytes.ts";
import { InvalidAuthenticationTag, randomBytes } from "../src/internal/crypto.ts";
import { replaceState } from "./protocolServices.ts";

function device(userId: string): ClientSecurity {
  const displayName = userId.charAt(0).toUpperCase() + userId.slice(1);
  return new ClientSecurity(userId, displayName, randomBytes(32));
}

function identity(userId: string, security: ClientSecurity) {
  return { credential: utf8(userId), signingPublicKey: security.signingPublicKey };
}

async function joinedGroup() {
  const alice = device("alice");
  const bob = device("bob");
  const genesis = alice.createGroup("client-api-group", "Client API");
  assert.deepEqual([genesis.groupId, genesis.title, genesis.epoch], ["client-api-group", "Client API", 0]);
  const [package_] = bob.generateKeyPackages();
  assert(package_);
  const added = await alice.addMember(genesis, package_.publicPackage, identity("bob", bob));
  const joined = await bob.joinGroup(added.welcome, package_.privatePackage, identity("alice", alice));
  assert.equal(genesis.epoch, 0);
  assert.equal(joined.groupId, genesis.groupId);
  assert.deepEqual(joined.transcriptHash, added.state.transcriptHash);
  return { alice, aliceGroup: added.state, bob, bobGroup: joined };
}

test("messages stage ratchets without advancing supplied state", async () => {
  const { alice, aliceGroup, bob, bobGroup } = await joinedGroup();
  const sent = alice.encryptMessage(aliceGroup, "hello");
  assert.equal(sent.envelope.groupId, aliceGroup.groupId);
  assert.equal(sent.envelope.epoch, aliceGroup.epoch);
  assert.equal(aliceGroup.epochMessageCount, 0);
  assert.equal(sent.state.epochMessageCount, 1);

  assert.throws(() => bob.decryptMessage(bobGroup, {
    ...sent.envelope, ciphertext: concatBytes(sent.envelope.ciphertext, new Uint8Array(1)),
  }), InvalidAuthenticationTag);
  assert.equal(bobGroup.epochMessageCount, 0);
  const received = bob.decryptMessage(bobGroup, sent.envelope);
  assert.deepEqual([received.senderLeafIndex, received.plaintext], [0, "hello"]);
  assert.equal(bobGroup.epochMessageCount, 0);
  assert.equal(received.state.epochMessageCount, 1);

  const reply = bob.encryptMessage(received.state, "reply");
  assert.equal(received.state.epochMessageCount, 1);
  const acknowledged = alice.decryptMessage(sent.state, reply.envelope);
  assert.deepEqual([acknowledged.senderLeafIndex, acknowledged.plaintext], [1, "reply"]);
  assert.equal(acknowledged.state.epochMessageCount, 2);
});

test("merge commit requires current state and consumes transition once", async () => {
  const { alice, aliceGroup, bob, bobGroup } = await joinedGroup();
  const charlie = device("charlie");
  const [package_] = charlie.generateKeyPackages();
  assert(package_);
  const added = await alice.addMember(aliceGroup, package_.publicPackage, identity("charlie", charlie));
  const staged = await bob.processCommit(bobGroup, added.commit);
  const sameCommit = await bob.processCommit(bobGroup, added.commit);
  assert.equal(bobGroup.epoch, 1);

  const sent = alice.encryptMessage(aliceGroup, "old epoch");
  const advanced = bob.decryptMessage(bobGroup, sent.envelope).state;
  for (const stale of [
    replaceState(bobGroup, { groupId: "different-group" }),
    replaceState(bobGroup, { epoch: bobGroup.epoch + 1 }),
    replaceState(bobGroup, { transcriptHash: new Uint8Array(32) }),
    advanced,
  ]) {
    assert.throws(() => bob.mergeCommit(stale, staged), /does not match the current group state/);
  }

  const merged = bob.mergeCommit(bobGroup, staged);
  assert.equal(merged.epoch, added.state.epoch);
  assert.equal(merged.epoch, 2);
  assert.deepEqual(merged.transcriptHash, added.state.transcriptHash);
  assert.equal(bobGroup.epoch, 1);
  assert.throws(() => bob.mergeCommit(bobGroup, staged), /already been merged/);
  assert.throws(() => bob.mergeCommit(merged, sameCommit), /does not match the current group state/);
  await assert.rejects(bob.processCommit(merged, added.commit), /group or epoch mismatch/);
});

test("processing snapshots mutable inputs across the asynchronous HPKE step", async () => {
  const { alice, aliceGroup, bob, bobGroup } = await joinedGroup();
  const charlie = device("charlie");
  const [package_] = charlie.generateKeyPackages();
  assert(package_);
  const added = await alice.addMember(aliceGroup, package_.publicPackage, identity("charlie", charlie));
  const original = bobGroup.transcriptHash.slice();
  const processing = bob.processCommit(bobGroup, added.commit);
  bobGroup.transcriptHash.fill(0);
  added.commit.confirmationTag.fill(0);
  for (const node of added.commit.updatePath.nodes) {
    for (const ciphertext of node.encryptedPathSecrets.values()) ciphertext.fill(0);
  }
  const staged = await processing;
  assert.throws(() => bob.mergeCommit(bobGroup, staged), /does not match the current group state/);
  const restored = replaceState(bobGroup, { transcriptHash: original });
  assert.deepEqual(bob.mergeCommit(restored, staged).transcriptHash, added.state.transcriptHash);
});

test("the public client pins local devices and returns fresh package pairs", async () => {
  const { alice, aliceGroup, bob, bobGroup } = await joinedGroup();
  const [one, two] = bob.generateKeyPackages(2);
  assert(one && two);
  assert.notEqual(one.publicPackage.packageId, two.publicPackage.packageId);
  assert.equal(one.privatePackage.packageId, one.publicPackage.packageId);
  assert.equal(two.privatePackage.packageId, two.publicPackage.packageId);
  assert.deepEqual(bob.generateKeyPackages(0), []);
  assert.throws(() => bob.generateKeyPackages(-1), /non-negative/);
  assert.throws(() => new ClientSecurity("bob", "Bob", new Uint8Array(31)), /account signing key is invalid/);
  assert.equal(ClientSecurity.verifyKeyPackage(one.publicPackage, identity("bob", bob)), true);
  assert.equal(ServerSecurity.verifyKeyPackage(one.publicPackage, "bob", bob.signingPublicKey), true);
  assert.equal(ClientSecurity.verifyKeyPackage(one.publicPackage, identity("alice", alice)), false);
  const sent = alice.encryptMessage(aliceGroup, "private");
  assert.throws(() => alice.decryptMessage(bobGroup, sent.envelope), /does not belong to this device/);
  assert.throws(() => bob.encryptMessage(aliceGroup, "invalid sender"), /does not own/);
  assert.throws(() => bob.mergeCommit(bobGroup, Object.freeze({}) as StagedCommit), /Invalid staged Commit/);
  await assert.rejects(alice.removeMember(bobGroup, 0), /Only the founder/);
});
