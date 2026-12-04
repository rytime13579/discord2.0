import { utf8 } from "./internal/bytes.ts";
import type { Bytes } from "./internal/bytes.ts";
import { verifyPackage } from "./internal/groupServices/keyServices/keyPackageService.ts";
import type { PublicKeyPackage } from "./models/keyModels/keyPackage.ts";

export class ServerSecurity {
  static verifyKeyPackage(
    package_: PublicKeyPackage, expectedUserId: string, expectedSigningKey: Bytes,
  ): boolean {
    return verifyPackage(package_, { credential: utf8(expectedUserId), signingPublicKey: expectedSigningKey });
  }
}
