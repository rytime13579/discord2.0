import { bytesToHex } from "../src/internal/bytes.ts";
import { sealHpke } from "../src/internal/hpke.ts";
import { encodeContext } from "../src/internal/groupServices/groupServiceHelpers/commitCodec.ts";
import { WelcomeService } from "../src/internal/groupServices/groupServiceHelpers/welcomeService.ts";
import { TreeKeyService } from "../src/internal/groupServices/keyServices/treeKeyService.ts";
import { MessageService } from "../src/internal/messageServices/messageService.ts";
import { groupState, hex, participants, vector } from "./vectors.ts";

const { alice, publicPackage } = participants();
const state = groupState(1);
const welcome = await new WelcomeService().buildWelcome(alice, publicPackage, state, hex(vector.seedOne));
const message = new MessageService().encrypt(alice, state, vector.text);
const hpke = await sealHpke(hex(vector.bobInitPublic), hex(vector.hpkeInfo), hex(vector.commitSecret));
const built = await new TreeKeyService().buildUpdate(state, state.ratchetTree, encodeContext(state));
const parent = built.updatePath.nodes[0]!;

console.log(JSON.stringify({
  welcomeInfo: bytesToHex(welcome.encryptedGroupInfo),
  welcomeSecrets: bytesToHex(welcome.encryptedGroupSecrets),
  messageMetadata: bytesToHex(message.encryptedSenderData),
  messageCiphertext: bytesToHex(message.ciphertext),
  hpkeCiphertext: bytesToHex(hpke),
  updateLeaf: bytesToHex(built.updatePath.leafPublicKey),
  updateParent: bytesToHex(parent.publicKey),
  updatePayload: bytesToHex(parent.encryptedPathSecrets.get(2)!),
  updateCommitSecret: bytesToHex(built.secrets.commitSecret),
}));
