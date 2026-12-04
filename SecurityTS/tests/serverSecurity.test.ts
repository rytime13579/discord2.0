import assert from "node:assert/strict";
import { test } from "node:test";
import { ServerSecurity, PublicKeyPackage } from "discord2-security-ts";
import { utf8 } from "../src/internal/bytes.ts";
import { signEd25519, x25519PublicKey } from "../src/internal/crypto.ts";
import { generatePackages } from "../src/internal/groupServices/keyServices/keyPackageService.ts";
import { User } from "../src/models/user.ts";
import { hex, participants, vector } from "./vectors.ts";

test("verify key package binds exact user id and pinned signing key", () => {
  const userId = "caf\u00e9";
  const device = new User(userId, "Cafe");
  const signingKey = device.signingPublicKey;
  const [package_] = generatePackages(device, utf8(userId), 1);
  assert(package_);
  assert.equal(ServerSecurity.verifyKeyPackage(package_, userId, signingKey), true);
  assert.equal(ServerSecurity.verifyKeyPackage(package_, "cafe\u0301", signingKey), false);
  assert.equal(ServerSecurity.verifyKeyPackage(package_, userId, new Uint8Array(32)), false);
  const changed = new PublicKeyPackage(
    package_.packageId + "-changed", package_.credential, package_.initPublicKey,
    package_.leafPublicKey, package_.signingPublicKey, package_.signature,
  );
  assert.equal(ServerSecurity.verifyKeyPackage(changed, userId, signingKey), false);
  const privatePackage = device.privatePackages.get(package_.packageId)!;
  for (const [key, publicKey] of [
    [privatePackage.initPrivateKey, package_.initPublicKey], [privatePackage.leafPrivateKey, package_.leafPublicKey],
  ] as const) {
    assert.equal(key[0]! & 7, 0);
    assert.equal(key[31]! >>> 6, 1);
    assert.deepEqual(x25519PublicKey(key), publicKey);
  }
});

test("rejects noncanonical, unusable, and duplicate X25519 public keys with otherwise valid signatures", () => {
  const { bob, publicPackage } = participants();
  for (const key of [
    new Uint8Array(31), new Uint8Array(32), hex("ed" + "ff".repeat(30) + "7f"), publicPackage.leafPublicKey,
  ]) {
    const unsigned = new PublicKeyPackage(
      vector.packageId, publicPackage.credential, key, publicPackage.leafPublicKey, bob.signingPublicKey,
    );
    const signed = new PublicKeyPackage(
      unsigned.packageId, unsigned.credential, unsigned.initPublicKey, unsigned.leafPublicKey,
      unsigned.signingPublicKey, signEd25519(bob.signingSeed, unsigned.serializeUnsigned()),
    );
    assert.equal(ServerSecurity.verifyKeyPackage(signed, bob.userId, bob.signingPublicKey), false);
  }
  assert.equal(ServerSecurity.verifyKeyPackage(publicPackage, bob.userId, bob.signingPublicKey), true);
});
