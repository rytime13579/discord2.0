import { bytesToHex, concatBytes, decodeUtf8, equalBytes, uint32, utf8 } from "../bytes.ts";
import type { Bytes } from "../bytes.ts";
import { decryptAes128Gcm, encryptAes128Gcm, expandSha256, InvalidSignature, randomBytes, sha256, signEd25519, verifyEd25519 } from "../crypto.ts";
import { encodePythonJson } from "../pythonJson.ts";
import { SenderRatchet } from "../../models/groupModels/groupState.ts";
import type { EpochSecrets, GroupState } from "../../models/groupModels/groupState.ts";
import { ManagedGroupState } from "../../models/groupModels/managedGroupState.ts";
import type { ApplicationMessage } from "../../models/keyModels/protocols/applicationMessage.ts";
import type { User } from "../../models/user.ts";

const SIGNATURE_LABEL = utf8("6200 application signature v1/");
const KEY_LABEL = utf8("6200 application keys v1/");

export class MissingSenderGeneration extends Error {}

export function applicationContext(groupId: string, epoch: number, transcriptHash: Bytes): Bytes {
  return encodePythonJson(["6200 application v1", groupId, epoch, bytesToHex(transcriptHash)]);
}

function expand(secret: Bytes, label: Bytes, length: number): Bytes {
  return expandSha256(secret, concatBytes(KEY_LABEL, label), length);
}

export function initialRatchet(secrets: EpochSecrets, context: Bytes, leafIndex: number): SenderRatchet {
  return new SenderRatchet(expand(secrets.encryptionSecret, concatBytes(utf8("chain/"), context, uint32(leafIndex)), 32));
}

export function advanceRatchet(ratchet: SenderRatchet) {
  const generation = ratchet.nextGeneration;
  if (!Number.isInteger(generation) || generation < 0 || generation > 0xffff_ffff) {
    throw new RangeError("Sender ratchet generation is out of range.");
  }
  const material = expand(ratchet.chainSecret, concatBytes(utf8("step/"), uint32(generation)), 60);
  return {
    messageKey: material.slice(0, 16),
    nonce: material.slice(16, 28),
    nextRatchet: new SenderRatchet(material.slice(28), generation + 1),
  };
}

export function senderData(secret: Bytes, ciphertext: Bytes): readonly [Bytes, Bytes] {
  const material = expand(secret, concatBytes(utf8("sender-data/"), sha256(ciphertext)), 28);
  return [material.slice(0, 16), material.slice(16)];
}

function nonce(base: Bytes, guard: Bytes): Bytes {
  if (base.length !== guard.length) throw new Error("Invalid message nonce guard length.");
  return base.map((byte, index) => byte ^ guard[index]!);
}

function requireState(state: GroupState): readonly [ManagedGroupState, EpochSecrets] {
  if (state instanceof ManagedGroupState && state.epochSecrets !== null) return [state, state.epochSecrets];
  throw new Error("Application messages require an initialized managed group.");
}

/** Seal the bytes for one generation. The caller owns ratchet state and randomness. */
export function sealEnvelope(
  state: Pick<ManagedGroupState, "groupId" | "epoch" | "ownLeafIndex">, context: Bytes, signingSeed: Bytes,
  payload: Bytes, ratchet: SenderRatchet, secret: Bytes, getGuard: () => Bytes, derive = advanceRatchet,
): readonly [ApplicationMessage, SenderRatchet] {
  const step = derive(ratchet);
  const guard = getGuard();
  const metadata = concatBytes(uint32(state.ownLeafIndex), uint32(ratchet.nextGeneration), guard);
  const aad = concatBytes(context, metadata);
  const signature = signEd25519(signingSeed, concatBytes(SIGNATURE_LABEL, aad, payload));
  const ciphertext = encryptAes128Gcm(step.messageKey, nonce(step.nonce, guard), concatBytes(signature, payload), aad);
  const [metadataKey, metadataNonce] = senderData(secret, ciphertext);
  const encryptedSenderData = encryptAes128Gcm(metadataKey, metadataNonce, metadata, context);
  return [{ groupId: state.groupId, epoch: state.epoch, encryptedSenderData, ciphertext }, step.nextRatchet];
}

export function openEnvelope(
  message: ApplicationMessage, transcriptHash: Bytes, secret: Bytes,
  sender: (leafIndex: number) => readonly [Bytes, SenderRatchet],
  derive = advanceRatchet,
): readonly [number, string, SenderRatchet] {
  const context = applicationContext(message.groupId, message.epoch, transcriptHash);
  const [metadataKey, metadataNonce] = senderData(secret, message.ciphertext);
  const metadata = decryptAes128Gcm(metadataKey, metadataNonce, message.encryptedSenderData, context);
  if (metadata.length !== 20) throw new Error("Invalid sender metadata length.");
  const view = new DataView(metadata.buffer, metadata.byteOffset, metadata.byteLength);
  const leaf = view.getUint32(0);
  const generation = view.getUint32(4);
  const [signingKey, ratchet] = sender(leaf);
  if (generation > ratchet.nextGeneration) throw new MissingSenderGeneration("Message is replayed or out of order.");
  if (generation < ratchet.nextGeneration) throw new Error("Message is replayed or out of order.");

  const step = derive(ratchet);
  const aad = concatBytes(context, metadata);
  const signed = decryptAes128Gcm(step.messageKey, nonce(step.nonce, metadata.slice(8)), message.ciphertext, aad);
  const payload = signed.slice(64);
  if (!verifyEd25519(signingKey, signed.slice(0, 64), concatBytes(SIGNATURE_LABEL, aad, payload))) {
    throw new InvalidSignature("Invalid application message signature.");
  }
  return [leaf, decodeUtf8(payload), step.nextRatchet];
}

export class MessageService {
  protected advanceRatchet(ratchet: SenderRatchet): ReturnType<typeof advanceRatchet> {
    return advanceRatchet(ratchet);
  }

  encrypt(user: User, state: GroupState, plaintext: string): ApplicationMessage {
    const [managed, secrets] = requireState(state);
    const leaf = managed.ownLeafIndex;
    if (!equalBytes(user.signingPublicKey, managed.requireActiveSigningKey(leaf))) {
      throw new Error("Sender does not own the group's local leaf.");
    }
    const context = applicationContext(managed.groupId, managed.epoch, managed.transcriptHash);
    const payload = utf8(plaintext);
    if (managed.rotationDue) throw new Error("Epoch rotation required before sending another message.");
    const ratchet = managed.getSenderRatchet(leaf) ?? initialRatchet(secrets, context, leaf);
    const [message, next] = sealEnvelope(
      managed, context, user.signingSeed, payload, ratchet, secrets.senderDataSecret,
      () => randomBytes(12), (current) => this.advanceRatchet(current),
    );
    managed.setSenderRatchet(leaf, next);
    return message;
  }

  decryptWithSender(state: GroupState, message: ApplicationMessage): readonly [number, string] {
    const [managed, secrets] = requireState(state);
    if (message.groupId !== managed.groupId || message.epoch !== managed.epoch) {
      throw new Error("Application message group or epoch mismatch.");
    }
    const context = applicationContext(managed.groupId, managed.epoch, managed.transcriptHash);
    const [leaf, plaintext, next] = openEnvelope(message, managed.transcriptHash, secrets.senderDataSecret, (index) => {
      if (index === managed.ownLeafIndex) throw new Error("Skip delivery to the sender's local group state.");
      return [managed.requireActiveSigningKey(index), managed.getSenderRatchet(index) ?? initialRatchet(secrets, context, index)];
    }, (current) => this.advanceRatchet(current));
    managed.setSenderRatchet(leaf, next);
    return [leaf, plaintext];
  }

  decrypt(state: GroupState, message: ApplicationMessage): string {
    return this.decryptWithSender(state, message)[1];
  }
}
