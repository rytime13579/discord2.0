import { concatBytes, equalBytes, uint32, utf8 } from "../../internal/bytes.ts";
import type { Bytes } from "../../internal/bytes.ts";

export type Credential = Bytes;

export class PublicKeyPackage {
  readonly packageId: string;
  readonly credential: Credential;
  readonly initPublicKey: Bytes;
  readonly leafPublicKey: Bytes;
  readonly signingPublicKey: Bytes;
  readonly signature: Bytes;

  constructor(
    packageId: string, credential: Credential, initPublicKey: Bytes, leafPublicKey: Bytes,
    signingPublicKey: Bytes, signature: Bytes = new Uint8Array(),
  ) {
    this.packageId = packageId;
    this.credential = credential;
    this.initPublicKey = initPublicKey;
    this.leafPublicKey = leafPublicKey;
    this.signingPublicKey = signingPublicKey;
    this.signature = signature;
  }

  serializeUnsigned(): Bytes {
    const fields = [utf8(this.packageId), this.credential, this.initPublicKey, this.leafPublicKey, this.signingPublicKey];
    return concatBytes(utf8("6200 KeyPackage v1\0"), ...fields.flatMap((field) => [uint32(field.length), field]));
  }

  equals(other: PublicKeyPackage): boolean {
    return this.packageId === other.packageId
      && equalBytes(this.credential, other.credential)
      && equalBytes(this.initPublicKey, other.initPublicKey)
      && equalBytes(this.leafPublicKey, other.leafPublicKey)
      && equalBytes(this.signingPublicKey, other.signingPublicKey)
      && equalBytes(this.signature, other.signature);
  }
}

export class PrivateKeyPackage {
  readonly packageId: string;
  #initPrivateKey: Bytes;
  #leafPrivateKey: Bytes;

  constructor(packageId: string, initPrivateKey: Bytes, leafPrivateKey: Bytes) {
    this.packageId = packageId;
    this.#initPrivateKey = new Uint8Array(initPrivateKey);
    this.#leafPrivateKey = new Uint8Array(leafPrivateKey);
  }

  get initPrivateKey(): Bytes { return this.#initPrivateKey.slice(); }
  get leafPrivateKey(): Bytes { return this.#leafPrivateKey.slice(); }
}
