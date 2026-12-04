import { request } from "./browserAuth";
import { base64, unbase64 } from "./membershipCodec";
import { open, seal } from "./personalHistory";

interface PairingRequest {
  pairing_id: string;
  public_key: string;
  expires_at: string;
}

interface Envelope {
  public_key: string;
  ciphertext: string;
}

const endpoint = "/api/browser/history-pairing";
const curve = { name: "ECDH", namedCurve: "P-256" };
const encoder = new TextEncoder();

function socketFor(id: string): WebSocket {
  const url = new URL(endpoint + "/" + id + "/relay", window.location.origin);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return new WebSocket(url);
}

async function publicKey(pair: CryptoKeyPair): Promise<string> {
  return base64(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
}

async function pairingCode(account: string, pairing: PairingRequest): Promise<string> {
  const transcript = JSON.stringify(["group-chat history pairing code v1", account, pairing.pairing_id, pairing.public_key]);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(transcript)));
  const fingerprint = Array.from(digest.subarray(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return pairing.pairing_id + "." + fingerprint;
}

export async function verifyPairingCode(account: string, code: string): Promise<PairingRequest> {
  const id = code.split(".")[0];
  if (!id || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[0-9a-f]{32}$/.test(code)) {
    throw new Error("Invalid history pairing code.");
  }
  const pairing = await request<PairingRequest>(endpoint + "/" + id);
  if (await pairingCode(account, pairing) !== code) throw new Error("History pairing code does not match.");
  return pairing;
}

function context(account: string, pairing: PairingRequest, sender: string): string {
  return JSON.stringify(["group-chat history pairing envelope v1", account, pairing.pairing_id, pairing.public_key, sender]);
}

async function sharedKey(privateKey: CryptoKey, peer: string, aad: string): Promise<CryptoKey> {
  const publicKey = await crypto.subtle.importKey("raw", new Uint8Array(unbase64(peer)), curve, false, []);
  const secret = await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256);
  const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({
    name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: encoder.encode(aad),
  }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function beginPairing(
  account: string, signal: AbortSignal, received: (secret: string) => Promise<void>, failed: (error: string) => void,
): Promise<string> {
  const pair = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
  const pairing = await request<PairingRequest>(endpoint, "POST", { public_key: await publicKey(pair) });
  const code = await pairingCode(account, pairing);
  signal.throwIfAborted();
  const socket = socketFor(pairing.pairing_id);
  let delivered = false;
  const close = () => socket.close();
  signal.addEventListener("abort", close, { once: true });
  socket.onclose = () => {
    signal.removeEventListener("abort", close);
    if (!signal.aborted && !delivered) failed("History pairing ended. Request a new code.");
  };
  socket.onmessage = ({ data }: MessageEvent<unknown>) => {
    if (delivered || signal.aborted) return;
    delivered = true;
    void (async () => {
      if (typeof data !== "string") throw new Error("Expected a history pairing envelope.");
      const envelope = JSON.parse(data) as Envelope;
      const aad = context(account, pairing, envelope.public_key);
      const key = await sharedKey(pair.privateKey, envelope.public_key, aad);
      const secret = await open(key, aad, envelope.ciphertext);
      if (typeof secret !== "string") throw new Error("Invalid history pairing envelope.");
      if (!signal.aborted) await received(secret);
    })().catch(() => {
      if (!signal.aborted) failed("Could not unlock history from this pairing.");
    }).finally(() => socket.close());
  };
  return code;
}

export async function approvePairing(account: string, pairing: PairingRequest, secret: string): Promise<void> {
  const pair = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
  const sender = await publicKey(pair);
  const aad = context(account, pairing, sender);
  const key = await sharedKey(pair.privateKey, pairing.public_key, aad);
  const ciphertext = await seal(key, aad, secret);
  await new Promise<void>((resolve, reject) => {
    const socket = socketFor(pairing.pairing_id);
    socket.onopen = () => socket.send(JSON.stringify({ public_key: sender, ciphertext }));
    socket.onmessage = ({ data }: MessageEvent<unknown>) => {
      if (data === "approved") {
        resolve();
        socket.close();
      }
    };
    socket.onclose = () => reject(new Error("History pairing approval was not accepted."));
  });
}
