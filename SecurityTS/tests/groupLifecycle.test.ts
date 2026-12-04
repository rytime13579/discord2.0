import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeEpochZero, encodeEpochZero } from "discord2-security-ts";
import { concatBytes } from "../src/internal/bytes.ts";
import { InvalidAuthenticationTag, InvalidSignature, signEd25519 } from "../src/internal/crypto.ts";
import { GroupService } from "../src/internal/groupServices/groupService.ts";
import { encodeBody, encodeContext } from "../src/internal/groupServices/groupServiceHelpers/commitCodec.ts";
import { generatePackages } from "../src/internal/groupServices/keyServices/keyPackageService.ts";
import { MessageService, MissingSenderGeneration } from "../src/internal/messageServices/messageService.ts";
import { User } from "../src/models/user.ts";
import { chat, identity, managed, replaceState, send } from "./protocolServices.ts";

test("add welcome and existing member commit", async () => {
  const groups = new GroupService();
  const messages = new MessageService();
  const alice = new User("alice", "Alice");
  const bob = new User("bob", "Bob");
  const charlie = new User("charlie", "Charlie");
  const founder = groups.createGroup(alice, "Lifecycle");
  const [bobPackage] = generatePackages(bob, identity(bob).credential, 1);
  const first = await groups.addMember(alice, founder, bobPackage!, identity(bob));
  const joined = await groups.acceptWelcome(bob, first.welcome, identity(alice));
  assert.equal(joined.epoch, 1);
  assert.equal(first.state.epoch, 1);
  assert.deepEqual(joined.transcriptHash, first.state.transcriptHash);
  assert.deepEqual(joined.memberSigningKeys, first.state.memberSigningKeys);
  assert.deepEqual(joined.memberSigningKeys, [alice.signingPublicKey, bob.signingPublicKey]);
  assert.equal(messages.decrypt(joined, messages.encrypt(alice, first.state, "first epoch")), "first epoch");

  const [charliePackage] = generatePackages(charlie, identity(charlie).credential, 1);
  const second = await groups.addMember(alice, first.state, charliePackage!, identity(charlie));
  const bobState = await groups.applyCommit(joined, second.commit);
  const charlieState = await groups.acceptWelcome(charlie, second.welcome, identity(alice));
  const pairs = [[alice, second.state], [bob, bobState], [charlie, charlieState]] as const;
  const roster = pairs.map(([peer]) => peer.signingPublicKey);
  for (const [index, [, state]] of pairs.entries()) {
    assert.equal(state.epoch, 2);
    assert.equal(state.ownLeafIndex, index);
    assert.deepEqual(state.transcriptHash, second.state.transcriptHash);
    assert.deepEqual(state.memberSigningKeys, roster);
  }
  for (const [sender, senderState] of pairs) {
    const packet = messages.encrypt(sender, senderState, sender.userId);
    for (const [recipient, recipientState] of pairs) {
      if (recipient !== sender) assert.equal(messages.decrypt(recipientState, packet), sender.userId);
    }
  }
});

test("legacy snapshot and commits keep their original policy", async () => {
  const groups = new GroupService();
  const alice = new User("alice", "Alice");
  const bob = new User("bob", "Bob");
  const charlie = new User("charlie", "Charlie");
  const legacy = groups.createGroup(alice, "Legacy", "legacy-test-group", "legacy");
  const snapshot = encodeEpochZero(legacy);
  const founder = decodeEpochZero(snapshot, alice.signingPublicKey);
  assert.equal(founder.policy, "legacy");
  assert.deepEqual(encodeEpochZero(founder), snapshot);

  const [bobPackage] = generatePackages(bob, identity(bob).credential, 1);
  const first = await groups.addMember(alice, founder, bobPackage!, identity(bob));
  const joined = await groups.acceptWelcome(bob, first.welcome, identity(alice));
  assert.equal(joined.policy, "legacy");
  const [charliePackage] = generatePackages(charlie, identity(charlie).credential, 1);
  const second = await groups.addMember(bob, joined, charliePackage!, identity(charlie));
  const currentAlice = await groups.applyCommit(first.state, second.commit);
  const currentCharlie = await groups.acceptWelcome(charlie, second.welcome, identity(bob));
  assert.equal(currentCharlie.policy, "legacy");
  assert.equal(currentAlice.policy, "legacy");
  await assert.rejects(groups.removeMember(bob, second.state, 0), /Only the founder/);
  await assert.rejects(groups.rotateEpoch(bob, second.state), /Only the founder/);

  // A non-founder signature over the legacy context still lacks authority.
  const unauthorized = await groups.removeMember(bob, replaceState(second.state, { policy: "equal-member" }), 0);
  const body = encodeBody(encodeContext(currentCharlie), unauthorized.commit);
  const signature = signEd25519(bob.signingSeed, concatBytes(body, unauthorized.commit.confirmationTag));
  await assert.rejects(groups.applyCommit(currentCharlie, { ...unauthorized.commit, signature }), /Only the founder/);
  const { commit } = await groups.removeMember(alice, currentAlice, 1);
  assert.equal((await groups.applyCommit(currentCharlie, commit)).memberSigningKeys[1], null);
});

test("ratchet gaps and authentication failures preserve progress", async () => {
  const { messages, members: [alice, bob, charlie], groupId } = await chat();
  const receiver = managed(bob, groupId);
  const first = messages.encrypt(alice, managed(alice, groupId), "first");
  const second = messages.encrypt(alice, managed(alice, groupId), "second");
  const third = messages.encrypt(charlie, managed(charlie, groupId), "independent");
  assert.throws(() => messages.decrypt(receiver, second), MissingSenderGeneration);
  assert.equal(receiver.getSenderRatchet(0), undefined);
  assert.equal(messages.decrypt(receiver, third), "independent");
  const otherChain = receiver.getSenderRatchet(2);
  assert.equal(otherChain?.nextGeneration, 1);

  const ciphertext = first.ciphertext.slice();
  ciphertext[0] = ciphertext[0]! ^ 1;
  assert.throws(() => messages.decrypt(receiver, { ...first, ciphertext }), InvalidAuthenticationTag);
  assert.equal(receiver.getSenderRatchet(0), undefined);
  const wrongIdentity = replaceState(receiver, { memberSigningKeys: [charlie.signingPublicKey, ...receiver.memberSigningKeys.slice(1)] });
  assert.throws(() => messages.decrypt(wrongIdentity, first), InvalidSignature);
  assert.equal(receiver.getSenderRatchet(0), undefined);
  assert.equal(messages.decrypt(receiver, first), "first");
  assert.equal(messages.decrypt(receiver, second), "second");
  const chain = receiver.getSenderRatchet(0);
  assert.equal(chain?.nextGeneration, 2);
  assert.throws(() => messages.decrypt(receiver, first), /replayed or out of order/);
  assert.equal(receiver.getSenderRatchet(0), chain);
  assert.equal(receiver.getSenderRatchet(2), otherChain);
});

test("remove vacates leaf and old epoch secrets fail authentication", async () => {
  const { groups, messages, members: [alice, bob, charlie], groupId } = await chat();
  const former = managed(charlie, groupId);
  const result = await groups.removeMember(alice, managed(alice, groupId), former.ownLeafIndex);
  alice.groups.set(groupId, result.state);
  bob.groups.set(groupId, await groups.applyCommit(managed(bob, groupId), result.commit));
  for (const remaining of [alice, bob]) {
    const state = managed(remaining, groupId);
    assert.equal(state.memberSigningKeys[former.ownLeafIndex], null);
    assert.equal(state.ratchetTree.getLeaf(former.ownLeafIndex).publicKey.length, 0);
    assert.deepEqual(state.transcriptHash, result.state.transcriptHash);
  }
  await assert.rejects(groups.applyCommit(former, result.commit), /removed member/);
  const packet = send(messages, [alice, bob], groupId, alice, "after removal");
  send(messages, [alice, bob], groupId, bob, "still a member");
  assert.throws(() => messages.decrypt(former, packet), /epoch mismatch/);
  const oldSecrets = replaceState(former, { epoch: result.state.epoch, transcriptHash: result.state.transcriptHash });
  assert.throws(() => messages.decrypt(oldSecrets, packet), InvalidAuthenticationTag);
});

test("exposed identity key does not supply group secrets", async () => {
  const { messages, members: [alice, bob], groupId } = await chat();
  const receiver = managed(bob, groupId);
  const packet = messages.encrypt(alice, managed(alice, groupId), "private");
  const identityOnly = new User(bob.userId, bob.displayName, bob.signingSeed);
  assert.equal(identityOnly.groups.size, 0);
  assert.equal(identityOnly.privatePackages.size, 0);
  const noGroupSecrets = replaceState(receiver, { epochSecrets: null, privateTreeKeys: new Map(), senderRatchets: new Map() });
  assert.throws(() => messages.decrypt(noGroupSecrets, packet), /initialized managed group/);
  assert.equal(messages.decrypt(receiver, packet), "private");
});

test("retained epoch secrets allow same epoch history decryption", async () => {
  const { messages, members: [alice, bob], groupId } = await chat();
  const receiver = managed(bob, groupId);
  const packet = messages.encrypt(alice, managed(alice, groupId), "already received");
  assert.equal(messages.decrypt(receiver, packet), "already received");
  assert(receiver.epochSecrets);
  const exposed = replaceState(receiver, { senderRatchets: new Map(), privateTreeKeys: new Map() });
  assert.equal(messages.decrypt(exposed, packet), "already received");
});
