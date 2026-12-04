import { ClientSecurity, ServerSecurity, decodeEpochZero, encodeEpochZero } from "discord2-security-ts";

function device(userId: string): ClientSecurity {
  return new ClientSecurity(userId, userId, crypto.getRandomValues(new Uint8Array(32)));
}

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

/** Called by the browser harness after bundling with the browser target. */
export async function runBrowserSmoke(): Promise<void> {
  check(globalThis.isSecureContext && globalThis.crypto?.subtle, "Expected browser Web Crypto on a secure origin.");
  for (const name of ["Buffer", "process", "require"]) {
    check(!(name in globalThis), "Unexpected Node global: " + name);
  }

  const alice = device("alice");
  const bob = device("bob");
  const charlie = device("charlie");
  const aliceIdentity = { credential: new TextEncoder().encode("alice"), signingPublicKey: alice.signingPublicKey };
  const bobIdentity = { credential: new TextEncoder().encode("bob"), signingPublicKey: bob.signingPublicKey };
  const charlieIdentity = { credential: new TextEncoder().encode("charlie"), signingPublicKey: charlie.signingPublicKey };
  const [bobPackage] = bob.generateKeyPackages();
  const [charliePackage] = charlie.generateKeyPackages();
  check(bobPackage && charliePackage, "Expected one key package per device.");
  check(ServerSecurity.verifyKeyPackage(bobPackage.publicPackage, "bob", bobIdentity.signingPublicKey), "KeyPackage rejected.");

  const original = alice.createGroup("browser-security-smoke", "Browser smoke");
  const restored = decodeEpochZero(encodeEpochZero(original), aliceIdentity.signingPublicKey);
  const first = await alice.addMember(restored, bobPackage.publicPackage, bobIdentity);
  const joined = await bob.joinGroup(first.welcome, bobPackage.privatePackage, aliceIdentity);
  const second = await alice.addMember(first.state, charliePackage.publicPackage, charlieIdentity);
  await charlie.joinGroup(second.welcome, charliePackage.privatePackage, aliceIdentity);
  const pending = await bob.processCommit(joined, second.commit);
  const next = bob.mergeCommit(joined, pending);
  check(joined.epoch === 1 && next.epoch === 2, "Unexpected staged Commit epochs.");

  const outgoing = alice.encryptMessage(second.state, "Alice in the browser");
  const received = bob.decryptMessage(next, outgoing.envelope);
  check(received.plaintext === "Alice in the browser" && received.senderLeafIndex === 0, "Bob could not authenticate Alice.");
  const reply = bob.encryptMessage(received.state, "Bob in the browser");
  const opened = alice.decryptMessage(outgoing.state, reply.envelope);
  check(opened.plaintext === "Bob in the browser" && opened.state.epochMessageCount === 2, "Alice could not authenticate Bob.");
}
