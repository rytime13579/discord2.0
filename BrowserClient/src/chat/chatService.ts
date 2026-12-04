import { ClientSecurity } from "discord2-security-ts";

export interface LocalDeviceIdentity {
  userId: string;
  displayName: string;
  signingPrivateKey: Uint8Array;
}

/** Construct the device's security façade without coupling it to the UI or storage. */
export function createChatSecurity(identity: LocalDeviceIdentity): ClientSecurity {
  return new ClientSecurity(identity.userId, identity.displayName, identity.signingPrivateKey);
}

export function browserSecurityAvailable(): boolean {
  const webCrypto = globalThis.crypto;
  if (!globalThis.isSecureContext || !webCrypto?.subtle) return false;

  try {
    // Exercise the bundle with a temporary key. Account setup will supply its own identity.
    const client = createChatSecurity({
      userId: "browser-check",
      displayName: "Browser check",
      signingPrivateKey: webCrypto.getRandomValues(new Uint8Array(32)),
    });
    const [generated] = client.generateKeyPackages();
    return generated !== undefined && ClientSecurity.verifyKeyPackage(generated.publicPackage, {
      credential: new TextEncoder().encode("browser-check"),
      signingPublicKey: client.signingPublicKey,
    });
  } catch {
    return false;
  }
}
