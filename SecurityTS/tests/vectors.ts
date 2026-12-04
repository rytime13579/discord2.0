import data from "./vectors.json" with { type: "json" };
import { fromPythonHex, utf8 } from "../src/internal/bytes.ts";
import type { Bytes } from "../src/internal/bytes.ts";
import { sha256, x25519PublicKey } from "../src/internal/crypto.ts";
import { deriveEpochSecrets } from "../src/internal/groupServices/groupServiceHelpers/epochKeySchedule.ts";
import { ManagedGroupState } from "../src/models/groupModels/managedGroupState.ts";
import { RatchetTree } from "../src/models/groupModels/ratchetTree.ts";
import { PrivateKeyPackage, PublicKeyPackage } from "../src/models/keyModels/keyPackage.ts";
import { User } from "../src/models/user.ts";
import type { ApplicationMessage } from "../src/models/keyModels/protocols/applicationMessage.ts";

export const vector = data;
export const hex = fromPythonHex;

export function participants() {
  const alice = new User("alice", "Alice", hex(vector.aliceSeed));
  const bob = new User(vector.userId, "Bob", hex(vector.bobSeed));
  const publicPackage = new PublicKeyPackage(
    vector.packageId, utf8(vector.userId), hex(vector.bobInitPublic), hex(vector.bobLeafPublic),
    hex(vector.bobSigning), hex(vector.packageSignature),
  );
  const privatePackage = new PrivateKeyPackage(vector.packageId, hex(vector.bobInit), hex(vector.bobLeaf));
  return { alice, bob, publicPackage, privatePackage };
}

export function groupState(epoch: 0 | 1, ownLeafIndex = 0): ManagedGroupState {
  const tree = new RatchetTree();
  tree.insertLeaf(x25519PublicKey(hex(vector.aliceLeaf)));
  if (epoch) {
    tree.insertLeaf(hex(vector.bobLeafPublic));
    tree.root!.publicKey = x25519PublicKey(hex(vector.commitSecret));
  }
  const signingKeys = epoch ? [hex(vector.aliceSigning), hex(vector.bobSigning)] : [hex(vector.aliceSigning)];
  const secrets = deriveEpochSecrets(hex(epoch ? vector.seedOne : vector.seedZero));
  return new ManagedGroupState({
    groupId: vector.groupId, title: vector.title, epoch, ownLeafIndex, ratchetTree: tree, memberSigningKeys: signingKeys,
    transcriptHash: epoch ? sha256(hex(vector.genesis)) : hex(vector.genesis), epochSecrets: secrets,
    privateTreeKeys: new Map([[ownLeafIndex * 2, hex(ownLeafIndex ? vector.bobLeaf : vector.aliceLeaf)]]),
  });
}

export function applicationMessage(encryptedSenderData: Bytes, ciphertext: Bytes): ApplicationMessage {
  return { groupId: vector.groupId, epoch: 1, encryptedSenderData, ciphertext };
}
