import { Proposal, PublicKeyPackage } from "discord2-security-ts";
import type { SignedCommit, Welcome } from "discord2-security-ts";

export function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function unbase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (byte) => byte.charCodeAt(0));
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function unhex(value: string): Uint8Array {
  if (typeof value !== "string" || !/^(?:[0-9a-f]{2})+$/.test(value)) throw new Error("Invalid membership bytes.");
  return Uint8Array.from(value.match(/../g)!, (pair) => Number.parseInt(pair, 16));
}

export function encodePackage(key: PublicKeyPackage) {
  return {
    package_id: key.packageId, credential: base64(key.credential),
    init_public_key: base64(key.initPublicKey), leaf_public_key: base64(key.leafPublicKey),
    signing_public_key: base64(key.signingPublicKey), signature: base64(key.signature),
  };
}

export function decodePackage(key: ReturnType<typeof encodePackage>): PublicKeyPackage {
  return new PublicKeyPackage(key.package_id, unbase64(key.credential), unbase64(key.init_public_key),
    unbase64(key.leaf_public_key), unbase64(key.signing_public_key), unbase64(key.signature));
}

function encodeWire(value: object): string {
  return base64(new TextEncoder().encode(JSON.stringify({ version: 1, ...value })));
}

function decodeWire<T extends object>(value: string): T {
  const decoded = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(unbase64(value))) as T & { version: number };
  if (decoded?.version !== 1) throw new Error("Unsupported membership artifact.");
  return decoded;
}

// Match the Python client's membership wire format. SecurityTS authenticates the decoded artifact.
function commitDocument(commit: SignedCommit) {
  const [proposal] = commit.proposals;
  if (!proposal || commit.proposals.length !== 1) throw new Error("Expected one membership proposal.");
  const key = proposal.invitee;
  return {
    group_id: commit.groupId, epoch: commit.epoch, sender: commit.senderLeafIndex,
    action: proposal.action, target: proposal.targetLeafIndex,
    package: key === null ? null : {
      id: key.packageId, credential: hex(key.credential), init: hex(key.initPublicKey),
      leaf: hex(key.leafPublicKey), signing: hex(key.signingPublicKey), signature: hex(key.signature),
    },
    leaf: hex(commit.updatePath.leafPublicKey),
    nodes: commit.updatePath.nodes.map((node) => ({
      index: node.nodeIndex, key: hex(node.publicKey),
      encrypted: Array.from(node.encryptedPathSecrets, ([index, secret]) => [index, hex(secret)] as const),
    })),
    tag: hex(commit.confirmationTag), signature: hex(commit.signature),
  };
}

export function encodeCommit(commit: SignedCommit): string {
  return encodeWire(commitDocument(commit));
}

export function decodeCommit(payload: string): SignedCommit {
  const doc = decodeWire<ReturnType<typeof commitDocument>>(payload);
  const key = doc.package;
  const invitee = key === null ? null : new PublicKeyPackage(key.id, unhex(key.credential), unhex(key.init),
    unhex(key.leaf), unhex(key.signing), unhex(key.signature));
  return {
    groupId: doc.group_id, epoch: doc.epoch, senderLeafIndex: doc.sender,
    proposals: [new Proposal(doc.group_id, doc.epoch, doc.sender, doc.action, invitee, doc.target)],
    updatePath: {
      leafPublicKey: unhex(doc.leaf),
      nodes: doc.nodes.map((node) => {
        const secrets = new Map(node.encrypted.map(([index, secret]) => [index, unhex(secret)]));
        if (secrets.size !== node.encrypted.length) throw new Error("Duplicate Commit path entry.");
        return { nodeIndex: node.index, publicKey: unhex(node.key), encryptedPathSecrets: secrets };
      }),
    },
    signature: unhex(doc.signature), confirmationTag: unhex(doc.tag),
  };
}

export function encodeWelcome(welcome: Welcome): string {
  return encodeWire({ package_id: welcome.packageId, secrets: hex(welcome.encryptedGroupSecrets), info: hex(welcome.encryptedGroupInfo) });
}

export function decodeWelcome(payload: string): Welcome {
  const doc = decodeWire<{ package_id: string; secrets: string; info: string }>(payload);
  return { packageId: doc.package_id, encryptedGroupSecrets: unhex(doc.secrets), encryptedGroupInfo: unhex(doc.info) };
}
