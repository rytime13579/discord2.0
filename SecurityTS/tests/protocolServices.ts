import assert from "node:assert/strict";
import { utf8 } from "../src/internal/bytes.ts";
import { GroupService } from "../src/internal/groupServices/groupService.ts";
import { generatePackages } from "../src/internal/groupServices/keyServices/keyPackageService.ts";
import { MessageService } from "../src/internal/messageServices/messageService.ts";
import { ManagedGroupState } from "../src/models/groupModels/managedGroupState.ts";
import type { SenderRatchet } from "../src/models/groupModels/groupState.ts";
import { User } from "../src/models/user.ts";

export type StateFields = ConstructorParameters<typeof ManagedGroupState>[0];

export function replaceState(state: ManagedGroupState, changes: Partial<StateFields>): ManagedGroupState {
  const senderRatchets = new Map<number, SenderRatchet>();
  for (const index of state.memberSigningKeys.keys()) {
    const ratchet = state.getSenderRatchet(index);
    if (ratchet) senderRatchets.set(index, ratchet);
  }
  return new ManagedGroupState({
    groupId: state.groupId, title: state.title, epoch: state.epoch, ownLeafIndex: state.ownLeafIndex,
    ratchetTree: state.ratchetTree, privateTreeKeys: state.privateTreeKeysSnapshot(), epochSecrets: state.epochSecrets,
    senderRatchets, memberSigningKeys: state.memberSigningKeys, transcriptHash: state.transcriptHash, policy: state.policy, ...changes,
  });
}

export function managed(user: User, groupId: string): ManagedGroupState {
  const state = user.groups.get(groupId);
  assert(state instanceof ManagedGroupState);
  return state;
}

export function identity(user: User) {
  return { credential: utf8(user.userId), signingPublicKey: user.signingPublicKey };
}

export async function chat(messages = new MessageService()) {
  const groups = new GroupService();
  const alice = new User("alice", "alice");
  const bob = new User("bob", "bob");
  const charlie = new User("charlie", "charlie");
  const groupId = groups.createGroup(alice, "Rotation test").groupId;
  const members: [User, User, User] = [alice, bob, charlie];
  const connected = [alice];
  for (const peer of [bob, charlie]) {
    const expected = identity(peer);
    const [package_] = generatePackages(peer, expected.credential, 1);
    const result = await groups.addMember(alice, managed(alice, groupId), package_!, expected);
    for (const existing of connected.slice(1)) {
      existing.groups.set(groupId, await groups.applyCommit(managed(existing, groupId), result.commit));
    }
    await groups.acceptWelcome(peer, result.welcome, identity(alice));
    alice.groups.set(groupId, result.state);
    connected.push(peer);
  }
  return { groups, messages, members, groupId };
}

export function send(messages: MessageService, members: readonly User[], groupId: string, sender: User, text: string) {
  const packet = messages.encrypt(sender, managed(sender, groupId), text);
  for (const peer of members) {
    if (peer !== sender) assert.equal(messages.decrypt(managed(peer, groupId), packet), text);
  }
  return packet;
}

export async function rotate(groups: GroupService, members: readonly User[], groupId: string) {
  const alice = members[0]!;
  const result = await groups.rotateEpoch(alice, managed(alice, groupId));
  for (const peer of members.slice(1)) {
    peer.groups.set(groupId, await groups.applyCommit(managed(peer, groupId), result.commit));
  }
  alice.groups.set(groupId, result.state);
  return result.commit;
}
