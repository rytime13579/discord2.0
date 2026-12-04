import { equalBytes } from "../../bytes.ts";
import type { Bytes } from "../../bytes.ts";
import { generateX25519PrivateKey, signEd25519, verifyEd25519, x25519PublicKey, x25519SharedSecret } from "../../crypto.ts";
import type { User } from "../../../models/user.ts";
import { PrivateKeyPackage, PublicKeyPackage } from "../../../models/keyModels/keyPackage.ts";

export interface TrustedIdentity {
  readonly credential: Bytes;
  readonly signingPublicKey: Bytes;
}

function checkCount(count: number): void {
  if (!Number.isSafeInteger(count) || count < 0) throw new RangeError("Package counts must be non-negative integers.");
}

export function generatePackages(user: User, credential: Bytes, count: number): PublicKeyPackage[] {
  checkCount(count);
  if (!(credential instanceof Uint8Array)) throw new TypeError("Credential must be encoded as bytes.");
  const packages: PublicKeyPackage[] = [];
  const privatePackages: PrivateKeyPackage[] = [];
  const signingKey = user.signingPublicKey;
  for (let index = 0; index < count; index++) {
    const id = globalThis.crypto.randomUUID().replaceAll("-", "");
    const initKey = generateX25519PrivateKey();
    const leafKey = generateX25519PrivateKey();
    const unsigned = new PublicKeyPackage(id, credential, x25519PublicKey(initKey), x25519PublicKey(leafKey), signingKey);
    packages.push(new PublicKeyPackage(
      id, credential, unsigned.initPublicKey, unsigned.leafPublicKey, signingKey,
      signEd25519(user.signingSeed, unsigned.serializeUnsigned()),
    ));
    privatePackages.push(new PrivateKeyPackage(id, initKey, leafKey));
  }
  for (const package_ of privatePackages) user.privatePackages.set(package_.packageId, package_);
  return packages;
}

function canonicalX25519(key: Bytes): boolean {
  if (key.length !== 32) return false;
  let number = 0n;
  for (let index = key.length - 1; index >= 0; index--) number = (number << 8n) | BigInt(key[index]!);
  return number < (1n << 255n) - 19n;
}

export function verifyPackage(package_: PublicKeyPackage, expected: TrustedIdentity): boolean {
  if (!package_.packageId
      || !equalBytes(package_.credential, expected.credential)
      || !equalBytes(package_.signingPublicKey, expected.signingPublicKey)
      || equalBytes(package_.initPublicKey, package_.leafPublicKey)) return false;

  try {
    if (!verifyEd25519(expected.signingPublicKey, package_.signature, package_.serializeUnsigned())) return false;
    const probe = generateX25519PrivateKey();
    for (const key of [package_.initPublicKey, package_.leafPublicKey]) {
      if (!canonicalX25519(key)) return false;
      x25519SharedSecret(probe, key);
    }
    return true;
  } catch {
    return false;
  }
}

export function consumePackage(user: User, packageId: string): void {
  if (!user.privatePackages.delete(packageId)) throw new Error("Unknown private key package: " + packageId);
}

export function replenishPackages(user: User, credential: Bytes, available: number, target: number): PublicKeyPackage[] {
  checkCount(available);
  checkCount(target);
  return generatePackages(user, credential, Math.max(0, target - available));
}
