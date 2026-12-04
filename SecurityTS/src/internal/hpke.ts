import { Aes128Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import { concatBytes } from "./bytes.ts";
import type { Bytes } from "./bytes.ts";

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes128Gcm(),
});
const ENCAPSULATED_KEY_SIZE = 32;
const TAG_SIZE = 16;

function buffer(bytes: Bytes): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

export async function sealHpke(recipientKey: Bytes, info: Bytes, plaintext: Bytes): Promise<Bytes> {
  const encodedKey = buffer(recipientKey);
  const context = buffer(info);
  const payload = buffer(plaintext);
  const recipientPublicKey = await suite.kem.deserializePublicKey(encodedKey);
  const { enc, ct } = await suite.seal({ recipientPublicKey, info: context }, payload);
  return concatBytes(new Uint8Array(enc), new Uint8Array(ct));
}

export async function openHpke(privateKey: Bytes, info: Bytes, encrypted: Bytes): Promise<Bytes> {
  if (encrypted.length < ENCAPSULATED_KEY_SIZE + TAG_SIZE) throw new Error("Truncated HPKE ciphertext.");
  const encodedKey = buffer(privateKey);
  const context = buffer(info);
  const enc = buffer(encrypted.subarray(0, ENCAPSULATED_KEY_SIZE));
  const ct = buffer(encrypted.subarray(ENCAPSULATED_KEY_SIZE));
  const recipientKey = await suite.kem.deserializePrivateKey(encodedKey);
  return new Uint8Array(await suite.open({ recipientKey, enc, info: context }, ct));
}
