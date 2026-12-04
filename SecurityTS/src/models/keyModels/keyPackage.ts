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
}

export function equalKeyPackages(left: PublicKeyPackage, right: PublicKeyPackage): boolean {
  return left.packageId === right.packageId
    && equalBytes(left.credential, right.credential)
    && equalBytes(left.initPublicKey, right.initPublicKey)
    && equalBytes(left.leafPublicKey, right.leafPublicKey)
    && equalBytes(left.signingPublicKey, right.signingPublicKey)
    && equalBytes(left.signature, right.signature);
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
