import { ed25519 } from "@noble/curves/ed25519.js";
import type { GeneratedKeyPackage } from "discord2-security-ts";
import { createChatSecurity } from "./chatService";
import { base64, unbase64 } from "./membershipCodec";

export interface BrowserSession {
  username: string;
  account_id?: string;
  device_id: string | null;
  device_challenge: string;
}

export interface BrowserDevice {
  device_id: string;
  revoked: boolean;
  group_approved: boolean;
  browser_name: string | null;
  os_name: string | null;
  label: string | null;
}

export class BrowserAuthError extends Error {
  readonly status: number;

  constructor(status: number, message: string, readonly archiveRejection: string | null = null) {
    super(message);
    this.status = status;
  }
}

export async function request<T>(path: string, method = "GET", body?: unknown, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    method,
    credentials: "same-origin",
    cache: "no-store",
    ...(method === "GET" ? {} : { headers: { "X-Chat-CSRF": "1", "Content-Type": "application/json" } }),
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    ...(signal === undefined ? {} : { signal }),
  });
  if (!response.ok) {
    const error: unknown = await response.json().catch(() => null);
    const detail = error && typeof error === "object" && "detail" in error && typeof error.detail === "string"
      ? error.detail : "Could not reach the chat server.";
    throw new BrowserAuthError(response.status, detail, response.headers.get("X-Archive-Rejection"));
  }
  return (response.status === 204 ? undefined : await response.json()) as T;
}

export async function loadDeviceSecurity(username: string, deviceId: string) {
  const { seed, offer } = await updateLocalDevice(username, (current) => current);
  if (offer?.deviceId !== deviceId) throw new Error("This device identity is unavailable.");
  return createChatSecurity({ userId: deviceId, displayName: username, signingPrivateKey: seed });
}

export function getSession(): Promise<BrowserSession> {
  return request("/api/browser/session");
}

export function listDevices(): Promise<BrowserDevice[]> {
  return request("/api/browser/devices");
}

export function labelDevice(deviceId: string, label: string): Promise<BrowserDevice> {
  return request("/api/browser/devices/" + encodeURIComponent(deviceId), "PATCH", { label });
}

export async function approveGroupDevice(currentDeviceId: string, target: string): Promise<BrowserDevice> {
  const session = await getSession();
  if (session.device_id !== currentDeviceId) throw new BrowserAuthError(401, "This browser session has changed.");
  const { seed } = await updateLocalDevice(session.username, (current) => {
    if (current.offer?.deviceId !== currentDeviceId) throw new Error("This device identity is unavailable.");
    return current;
  });
  const encoder = new TextEncoder();
  const label = encoder.encode("6200 browser group approval v1\0");
  const challenge = unbase64(session.device_challenge);
  const device = encoder.encode(target);
  const proof = new Uint8Array(label.length + challenge.length + device.length);
  proof.set(label);
  proof.set(challenge, label.length);
  proof.set(device, label.length + challenge.length);
  return request("/api/browser/devices/" + encodeURIComponent(target) + "/group-approval", "PUT", {
    proof_b64: base64(ed25519.sign(proof, seed)),
  });
}

export function authenticate(mode: "signup" | "signin", username: string, password: string): Promise<BrowserSession> {
  return request("/api/browser/" + mode, "POST", { username, password });
}

export function signOut(): Promise<void> {
  return request("/api/browser/signout", "POST");
}

export function renewSession(): Promise<BrowserSession> {
  return request("/api/browser/session/renew", "POST");
}

export function revokeDevice(deviceId: string): Promise<void> {
  return request("/api/browser/devices/" + encodeURIComponent(deviceId), "DELETE");
}

interface StoredPackage {
  deviceId: string;
  packageId: string;
  credential: Uint8Array;
  initPublicKey: Uint8Array;
  leafPublicKey: Uint8Array;
  signingPublicKey: Uint8Array;
  signature: Uint8Array;
  initPrivateKey: Uint8Array;
  leafPrivateKey: Uint8Array;
}

interface LocalDevice {
  seed: Uint8Array;
  offer?: StoredPackage;
}

function openDeviceStore(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("group-chat-browser", 1);
    open.onupgradeneeded = () => { open.result.createObjectStore("devices"); };
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
}

async function updateLocalDevice(username: string, update: (current: LocalDevice) => LocalDevice): Promise<LocalDevice> {
  const db = await openDeviceStore();
  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction("devices", "readwrite");
      const store = transaction.objectStore("devices");
      const read = store.get(username);
      let updated: LocalDevice;
      read.onsuccess = () => {
        try {
          updated = update((read.result as LocalDevice | undefined) ?? {
            seed: crypto.getRandomValues(new Uint8Array(32)),
          });
          store.put(updated, username);
        } catch (error) {
          reject(error);
          transaction.abort();
        }
      };
      transaction.oncomplete = () => resolve(updated);
      transaction.onabort = () => reject(transaction.error ?? new Error("Could not save the browser identity."));
    });
  } finally {
    db.close();
  }
}

function storedOffer(deviceId: string, { publicPackage, privatePackage }: GeneratedKeyPackage): StoredPackage {
  return {
    deviceId, packageId: publicPackage.packageId, credential: publicPackage.credential,
    initPublicKey: publicPackage.initPublicKey, leafPublicKey: publicPackage.leafPublicKey,
    signingPublicKey: publicPackage.signingPublicKey, signature: publicPackage.signature,
    initPrivateKey: privatePackage.initPrivateKey, leafPrivateKey: privatePackage.leafPrivateKey,
  };
}

export async function enrollBrowser(session: BrowserSession): Promise<BrowserSession> {
  const { username } = session;
  const device = await updateLocalDevice(username, (current) => current);
  const challenge = unbase64(session.device_challenge);
  const label = new TextEncoder().encode("6200 browser device v1\0");
  const proof = new Uint8Array(label.length + challenge.length);
  proof.set(label);
  proof.set(challenge, label.length);
  const signer = createChatSecurity({ userId: username, displayName: username, signingPrivateKey: device.seed });
  const bound = await request<BrowserSession>("/api/browser/device", "POST", {
    signing_public_key_b64: base64(signer.signingPublicKey),
    proof_b64: base64(ed25519.sign(proof, device.seed)),
  });
  const deviceId = bound.device_id;
  if (!deviceId) throw new Error("The server did not bind this browser to a device.");

  const { offer } = await updateLocalDevice(username, (current) => {
    if (current.offer?.deviceId === deviceId) return current;
    const security = createChatSecurity({ userId: deviceId, displayName: username, signingPrivateKey: current.seed });
    const [generated] = security.generateKeyPackages();
    if (!generated) throw new Error("Could not generate a device key package.");
    return { ...current, offer: storedOffer(deviceId, generated) };
  });
  if (!offer) throw new Error("Could not load the device key package.");
  await request("/api/users/" + encodeURIComponent(deviceId) + "/key-packages/" + encodeURIComponent(offer.packageId), "PUT", {
    package_id: offer.packageId, credential: base64(offer.credential),
    init_public_key: base64(offer.initPublicKey), leaf_public_key: base64(offer.leafPublicKey),
    signing_public_key: base64(offer.signingPublicKey), signature: base64(offer.signature),
  });
  return bound;
}
