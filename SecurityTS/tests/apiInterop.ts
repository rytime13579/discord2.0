import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  ClientSecurity, EPOCH_MESSAGE_LIMIT, Proposal, PublicKeyPackage, ServerSecurity,
} from "discord2-security-ts";
import type { ApplicationMessage, GroupPolicy, ManagedGroupState, SignedCommit, Welcome } from "discord2-security-ts";
import { bytesToHex, fromPythonHex as hex, utf8 } from "../src/internal/bytes.ts";

interface WireIdentity { userId: string; signingKey: string }
interface WirePackage {
  id: string;
  credential: string;
  init: string;
  leaf: string;
  signing: string;
  signature: string;
}
interface WireCommit {
  version: 1;
  group_id: string;
  epoch: number;
  sender: number;
  action: string;
  target: number | readonly number[] | null;
  package: WirePackage | null;
  leaf: string;
  nodes: { index: number; key: string; encrypted: [number, string][] }[];
  tag: string;
  signature: string;
}
interface WireWelcome { version: 1; package_id: string; secrets: string; info: string }
interface WireMessage { group_id: string; epoch: number; encrypted_sender_data: string; ciphertext: string }
interface GroupSummary { epoch: number; transcript: string; policy: GroupPolicy; count: number; roster: (string | null)[] }
interface CommitReply extends GroupSummary { commit: WireCommit }
interface AddReply extends CommitReply { welcome: WireWelcome }
interface PackageReply { package: WirePackage; identity: WireIdentity }

function packPackage(package_: PublicKeyPackage): WirePackage {
  return {
    id: package_.packageId, credential: bytesToHex(package_.credential), init: bytesToHex(package_.initPublicKey),
    leaf: bytesToHex(package_.leafPublicKey), signing: bytesToHex(package_.signingPublicKey),
    signature: bytesToHex(package_.signature),
  };
}

function readPackage(package_: WirePackage): PublicKeyPackage {
  return new PublicKeyPackage(
    package_.id, hex(package_.credential), hex(package_.init), hex(package_.leaf), hex(package_.signing), hex(package_.signature),
  );
}

function packCommit(commit: SignedCommit): WireCommit {
  const [proposal] = commit.proposals;
  assert(proposal);
  return {
    version: 1, group_id: commit.groupId, epoch: commit.epoch, sender: commit.senderLeafIndex,
    action: proposal.action, target: proposal.targetLeafIndex, package: proposal.invitee === null ? null : packPackage(proposal.invitee),
    leaf: bytesToHex(commit.updatePath.leafPublicKey),
    nodes: commit.updatePath.nodes.map((node) => ({
      index: node.nodeIndex, key: bytesToHex(node.publicKey),
      encrypted: Array.from(node.encryptedPathSecrets, ([index, secret]) => [index, bytesToHex(secret)]),
    })),
    tag: bytesToHex(commit.confirmationTag), signature: bytesToHex(commit.signature),
  };
}

function readCommit(commit: WireCommit): SignedCommit {
  assert.equal(commit.version, 1);
  return {
    groupId: commit.group_id, epoch: commit.epoch, senderLeafIndex: commit.sender,
    proposals: [new Proposal(
      commit.group_id, commit.epoch, commit.sender, commit.action,
      commit.package === null ? null : readPackage(commit.package), commit.target,
    )],
    updatePath: {
      leafPublicKey: hex(commit.leaf),
      nodes: commit.nodes.map((node) => ({
        nodeIndex: node.index, publicKey: hex(node.key),
        encryptedPathSecrets: new Map(node.encrypted.map(([index, secret]) => [index, hex(secret)])),
      })),
    },
    confirmationTag: hex(commit.tag), signature: hex(commit.signature),
  };
}

function packWelcome(welcome: Welcome): WireWelcome {
  return {
    version: 1, package_id: welcome.packageId, secrets: bytesToHex(welcome.encryptedGroupSecrets), info: bytesToHex(welcome.encryptedGroupInfo),
  };
}

function readWelcome(welcome: WireWelcome): Welcome {
  assert.equal(welcome.version, 1);
  return { packageId: welcome.package_id, encryptedGroupSecrets: hex(welcome.secrets), encryptedGroupInfo: hex(welcome.info) };
}

function packMessage(message: ApplicationMessage): WireMessage {
  return {
    group_id: message.groupId, epoch: message.epoch,
    encrypted_sender_data: bytesToHex(message.encryptedSenderData), ciphertext: bytesToHex(message.ciphertext),
  };
}

function readMessage(message: WireMessage): ApplicationMessage {
  return {
    groupId: message.group_id, epoch: message.epoch,
    encryptedSenderData: hex(message.encrypted_sender_data), ciphertext: hex(message.ciphertext),
  };
}

function readIdentity(identity: WireIdentity) {
  return { credential: utf8(identity.userId), signingPublicKey: hex(identity.signingKey) };
}

function verifySummary(state: ManagedGroupState, summary: GroupSummary): void {
  assert.equal(state.epoch, summary.epoch);
  assert.equal(state.policy, summary.policy);
  assert.equal(state.epochMessageCount, summary.count);
  assert.equal(bytesToHex(state.transcriptHash), summary.transcript);
  assert.deepEqual(state.memberSigningKeys.map((key) => key === null ? null : bytesToHex(key)), summary.roster);
}

test("Python and TypeScript public APIs interoperate across Add, rotation and removal", { timeout: 45_000 }, async () => {
  const child = spawn(process.env.SECURITY_INTEROP_PYTHON ?? "python", ["-u", "-m", "SecurityTS.tests.api_interop"], {
    cwd: fileURLToPath(new URL("../../", import.meta.url)), stdio: ["pipe", "pipe", "inherit"],
  });
  await once(child, "spawn");
  const closed = once(child, "close") as Promise<[number | null, NodeJS.Signals | null]>;
  const lines = createInterface({ input: child.stdout });
  const replies = lines[Symbol.asyncIterator]();

  async function request<T>(operation: string, values: Record<string, unknown>): Promise<T> {
    child.stdin.write(JSON.stringify({ operation, ...values }) + "\n");
    const reply = await replies.next();
    assert(!reply.done, "Python did not reply to " + operation);
    return JSON.parse(reply.value) as T;
  }

  try {
    const bob = new ClientSecurity("bob", "Bob", globalThis.crypto.getRandomValues(new Uint8Array(32)));
    const bobIdentity = { userId: "bob", signingKey: bytesToHex(bob.signingPublicKey) };
    const [bobPackage] = bob.generateKeyPackages();
    assert(bobPackage);
    const started = await request<AddReply & { identity: WireIdentity }>("start", {
      package: packPackage(bobPackage.publicPackage), identity: bobIdentity,
    });
    let state = await bob.joinGroup(readWelcome(started.welcome), bobPackage.privatePackage, readIdentity(started.identity));
    verifySummary(state, started);
    assert.equal(state.epoch, 1);
    assert.equal(state.policy, "equal-member");
    assert.equal(started.commit.action, "add");

    async function fromTypeScript(plaintext: string, recipients: readonly string[]): Promise<WireMessage> {
      const before = state.epochMessageCount;
      const sent = bob.encryptMessage(state, plaintext);
      assert.equal(state.epochMessageCount, before);
      state = sent.state;
      const message = packMessage(sent.envelope);
      for (const recipient of recipients) {
        verifySummary(state, await request<GroupSummary>("receive", {
          userId: recipient, message, plaintext, senderLeafIndex: state.ownLeafIndex,
        }));
      }
      return message;
    }

    async function fromPython(sender: string, senderLeafIndex: number, plaintext: string, recipients: readonly string[]) {
      const { message } = await request<{ message: WireMessage }>("send", { userId: sender, plaintext });
      const before = state.epochMessageCount;
      const received = bob.decryptMessage(state, readMessage(message));
      assert.deepEqual([received.senderLeafIndex, received.plaintext], [senderLeafIndex, plaintext]);
      assert.equal(state.epochMessageCount, before);
      state = received.state;
      for (const recipient of recipients) {
        verifySummary(state, await request<GroupSummary>("receive", { userId: recipient, message, plaintext, senderLeafIndex }));
      }
    }

    async function applyOnBoth(result: CommitReply, pythonContinuers: readonly string[]) {
      const staged = await bob.processCommit(state, readCommit(result.commit));
      assert.equal(state.epoch, result.commit.epoch);
      state = bob.mergeCommit(state, staged);
      verifySummary(state, result);
      for (const peer of pythonContinuers) {
        verifySummary(state, await request<GroupSummary>("apply", { userId: peer, commit: result.commit }));
      }
    }

    await fromTypeScript("TypeScript to Python after Add", ["alice"]);
    await fromPython("alice", 0, "Python to TypeScript after Add", []);

    const carol = await request<PackageReply>("package", { userId: "carol" });
    const carolPackage = readPackage(carol.package);
    const carolIdentity = readIdentity(carol.identity);
    assert(ServerSecurity.verifyKeyPackage(carolPackage, "carol", carolIdentity.signingPublicKey));
    const added = await bob.addMember(state, carolPackage, carolIdentity);
    state = added.state;
    assert.equal(state.epoch, 2);
    verifySummary(state, await request<GroupSummary>("apply", { userId: "alice", commit: packCommit(added.commit) }));
    verifySummary(state, await request<GroupSummary>("join", {
      userId: "carol", welcome: packWelcome(added.welcome), inviter: bobIdentity,
    }));
    await fromTypeScript("Bob's group after TypeScript Commit and Welcome", ["alice", "carol"]);
    await fromPython("carol", 2, "Carol joined using a TypeScript Welcome", ["alice"]);

    const dana = await request<PackageReply>("package", { userId: "dana" });
    const pythonAdd = await request<AddReply>("add", { userId: "carol", package: dana.package, identity: dana.identity });
    assert.equal(pythonAdd.commit.sender, 2);
    await applyOnBoth(pythonAdd, ["alice"]);
    verifySummary(state, await request<GroupSummary>("join", {
      userId: "dana", welcome: pythonAdd.welcome, inviter: carol.identity,
    }));
    assert.equal(state.epoch, 3);

    for (let index = 0; index < EPOCH_MESSAGE_LIMIT; index++) {
      if (index % 2 === 0) {
        await fromTypeScript("closed-epoch TypeScript " + index, ["alice", "carol", "dana"]);
      } else {
        await fromPython("dana", 3, "closed-epoch Python " + index, ["alice", "carol"]);
      }
      assert.equal(state.epochMessageCount, index + 1);
    }
    assert.equal(state.rotationDue, true);

    const rotation = await request<CommitReply>("rotate", { userId: "dana" });
    assert.equal(rotation.commit.action, "rotate");
    assert.equal(rotation.commit.sender, 3);
    await applyOnBoth(rotation, ["alice", "carol"]);
    assert.equal(state.epoch, 4);
    assert.equal(state.epochMessageCount, 0);
    await fromTypeScript("TypeScript after rotation", ["alice", "carol", "dana"]);
    await fromPython("alice", 0, "Python after rotation", ["carol", "dana"]);

    const removal = await request<CommitReply>("remove", { userId: "carol", leafIndex: 0 });
    assert.equal(removal.commit.action, "remove");
    assert.equal(removal.commit.sender, 2);
    await applyOnBoth(removal, ["dana"]);
    assert.equal(state.epoch, 5);
    assert.equal(state.epochMessageCount, 0);
    assert.equal(state.memberSigningKeys[0], null);
    assert.equal(state.ratchetTree.getLeaf(0).publicKey.length, 0);
    assert.equal(state.ownLeafIndex, 1);
    await request("reject-removal", { userId: "alice", commit: removal.commit });
    const postRemoval = await fromTypeScript("TypeScript after removal", ["carol", "dana"]);
    await request("reject-message", { userId: "alice", message: postRemoval, transcript: removal.transcript });
    await fromPython("dana", 3, "Python after removal", ["carol"]);

    child.stdin.end();
    assert.deepEqual(await closed, [0, null]);
  } finally {
    lines.close();
    if (child.exitCode === null && child.signalCode === null) child.kill();
  }
});
