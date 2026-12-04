import assert from "node:assert/strict";
import { test } from "node:test";
import { InvalidSignature } from "../src/internal/crypto.ts";
import { MessageService } from "../src/internal/messageServices/messageService.ts";
import type { advanceRatchet } from "../src/internal/messageServices/messageService.ts";
import type { SenderRatchet } from "../src/models/groupModels/groupState.ts";
import { Proposal } from "../src/models/keyModels/protocols/proposal.ts";
import { chat, managed, rotate, send } from "./protocolServices.ts";

class ObservedMessages extends MessageService {
  readonly initial: SenderRatchet[] = [];
  readonly derived: ReturnType<typeof advanceRatchet>[] = [];

  protected override advanceRatchet(ratchet: SenderRatchet): ReturnType<typeof advanceRatchet> {
    this.initial.push(ratchet);
    const step = super.advanceRatchet(ratchet);
    this.derived.push(step);
    return step;
  }
}

test("ratchet advances only after signature verification", async () => {
  const messages = new ObservedMessages();
  const { members: [alice, bob, charlie], groupId } = await chat(messages);
  const sender = managed(alice, groupId);
  const receiver = managed(bob, groupId);
  const other = managed(charlie, groupId);
  const leaf = sender.ownLeafIndex;
  const packet = messages.encrypt(alice, sender, "Verified message");
  assert.equal(messages.derived.length, 1);
  assert.equal(messages.initial[0]?.nextGeneration, 0);
  const keys = receiver.memberSigningKeys;
  const wrongKeys = [...keys];
  wrongKeys[leaf] = charlie.signingPublicKey;
  receiver.memberSigningKeys = wrongKeys;
  try {
    assert.throws(() => messages.decryptWithSender(receiver, packet), InvalidSignature);
  } finally {
    receiver.memberSigningKeys = keys;
  }
  assert.equal(receiver.epochMessageCount, 0);
  assert.equal(receiver.getSenderRatchet(leaf), undefined);
  assert.equal(messages.derived.length, 2);
  assert.deepEqual(messages.decryptWithSender(receiver, packet), [leaf, "Verified message"]);
  assert.equal(messages.decrypt(other, packet), "Verified message");
  assert.equal(messages.derived.length, 4);

  const initial = messages.initial[0]!;
  const derived = messages.derived[0]!;
  for (const chain of messages.initial) {
    assert.deepEqual(chain.chainSecret, initial.chainSecret);
    assert.equal(chain.nextGeneration, 0);
  }
  for (const step of messages.derived) {
    assert.deepEqual(step.messageKey, derived.messageKey);
    assert.deepEqual(step.nonce, derived.nonce);
  }
  for (const state of [sender, receiver, other]) {
    const chain = state.getSenderRatchet(leaf);
    assert(chain);
    assert.deepEqual(chain.chainSecret, derived.nextRatchet.chainSecret);
    assert.equal(chain.nextGeneration, 1);
    assert.equal(state.epochMessageCount, 1);
  }
});

test("seven messages rotate and repeat", async () => {
  const { groups, messages, members, groupId } = await chat();
  const [alice, bob] = members;
  const originalEpoch = managed(alice, groupId).epoch;
  const roster = managed(alice, groupId).memberSigningKeys;
  const positions = new Map(members.map((peer) => [peer.userId, managed(peer, groupId).ownLeafIndex]));
  for (let cycle = 0; cycle < 2; cycle++) {
    const oldSecrets = managed(alice, groupId).epochSecrets;
    assert(oldSecrets);
    let packet = send(messages, members, groupId, alice, "0");
    for (let i = 0; i < 7; i++) {
      if (i) packet = send(messages, members, groupId, members[i % 3]!, String(i));
      assert.equal(packet.epoch, originalEpoch + cycle);
      for (const peer of members) {
        assert.equal(managed(peer, groupId).epochMessageCount, i + 1);
        assert.equal(managed(peer, groupId).rotationDue, i === 6);
      }
    }
    assert.throws(() => messages.encrypt(alice, managed(alice, groupId), "too early"), /rotation required/);
    const commit = await rotate(groups, members, groupId);
    assert.equal(commit.proposals[0]!.action, "rotate");
    const newState = managed(alice, groupId);
    const newSecrets = newState.epochSecrets;
    assert(newSecrets);
    assert.notDeepEqual(newSecrets.encryptionSecret, oldSecrets.encryptionSecret);
    for (const peer of members) {
      const state = managed(peer, groupId);
      assert.equal(state.epoch, originalEpoch + cycle + 1);
      assert.equal(state.epochMessageCount, 0);
      assert.deepEqual(state.memberSigningKeys, roster);
      assert.equal(state.ownLeafIndex, positions.get(peer.userId));
      assert.deepEqual(state.transcriptHash, newState.transcriptHash);
      assert(state.epochSecrets);
      assert.deepEqual(state.epochSecrets.encryptionSecret, newSecrets.encryptionSecret);
    }
    assert.throws(() => messages.decrypt(managed(bob, groupId), packet), /epoch mismatch/);
    await assert.rejects(groups.applyCommit(managed(bob, groupId), commit), /epoch mismatch/);
  }
  assert.equal(send(messages, members, groupId, bob, "new epoch works").epoch, originalEpoch + 2);
});

test("early rotation and replay do not advance", async () => {
  const { groups, messages, members, groupId } = await chat();
  const [alice, bob, charlie] = members;
  await assert.rejects(groups.rotateEpoch(alice, managed(alice, groupId)), /limit has not been reached/);
  const packet = send(messages, members, groupId, alice, "first");
  assert.throws(() => messages.decrypt(managed(bob, groupId), packet), /replayed or out of order/);
  assert.equal(managed(bob, groupId).epochMessageCount, 1);
  for (let i = 0; i < 5; i++) send(messages, members, groupId, members[i % 3]!, String(i));
  const seventh = messages.encrypt(alice, managed(alice, groupId), "seventh");
  assert.equal(messages.decrypt(managed(charlie, groupId), seventh), "seventh");
  const result = await groups.rotateEpoch(alice, managed(alice, groupId));
  await assert.rejects(groups.applyCommit(managed(bob, groupId), result.commit), /remaining epoch messages/);
  assert.equal(managed(bob, groupId).epochMessageCount, 6);
  assert.equal(messages.decrypt(managed(bob, groupId), seventh), "seventh");
  const peerRotation = await groups.rotateEpoch(bob, managed(bob, groupId));
  assert.deepEqual((await groups.applyCommit(managed(alice, groupId), peerRotation.commit)).transcriptHash, peerRotation.state.transcriptHash);
  await assert.rejects(groups.applyCommit(managed(bob, groupId), { ...result.commit, signature: new Uint8Array(64) }), InvalidSignature);
  assert.equal((await groups.applyCommit(managed(bob, groupId), result.commit)).epochMessageCount, 0);
  assert.throws(() => new Proposal(groupId, managed(bob, groupId).epoch, 0, "rotate", null, 1), /membership payload/);
});

test("membership change resets count", async () => {
  const { groups, messages, members, groupId } = await chat();
  const [alice, bob, charlie] = members;
  send(messages, members, groupId, alice, "before removal");
  const former = managed(charlie, groupId);
  const result = await groups.removeMember(alice, managed(alice, groupId), former.ownLeafIndex);
  bob.groups.set(groupId, await groups.applyCommit(managed(bob, groupId), result.commit));
  alice.groups.set(groupId, result.state);
  const remaining = [alice, bob];
  assert(remaining.every((peer) => managed(peer, groupId).epochMessageCount === 0));
  for (let i = 0; i < 7; i++) send(messages, remaining, groupId, remaining[i % 2]!, String(i));
  await rotate(groups, remaining, groupId);
  for (const [index, peer] of remaining.entries()) {
    const state = managed(peer, groupId);
    assert.equal(state.epoch, result.state.epoch + 1);
    assert.equal(state.ownLeafIndex, index);
    assert.deepEqual(state.memberSigningKeys, result.state.memberSigningKeys);
    assert.equal(state.memberSigningKeys[former.ownLeafIndex], null);
    assert.equal(state.ratchetTree.getLeaf(former.ownLeafIndex).publicKey.length, 0);
  }
  const packet = send(messages, remaining, groupId, alice, "after rotation");
  assert.throws(() => messages.decrypt(former, packet), /epoch mismatch/);
});
