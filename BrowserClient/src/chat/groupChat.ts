import { EPOCH_MESSAGE_LIMIT, PrivateKeyPackage } from "discord2-security-ts";
import type { ClientSecurity, GroupPolicy, ManagedGroupState, SignedCommit, Welcome } from "discord2-security-ts";
import { BrowserAuthError, loadDeviceSecurity, request } from "./browserAuth";
import { PersonalHistory } from "./personalHistory";
import type { HistoryUpload, PersonalMessage } from "./personalHistory";
import { restore, snapshot, withChatStore } from "./chatStore";
import { base64, decodeCommit, decodePackage, decodeWelcome, encodeCommit, encodePackage, encodeWelcome, unbase64 } from "./membershipCodec";

type Roster = (string | null)[];
type DeliveryKind = "welcome" | "removed" | "rotation" | "commit";
interface Delivery {
  delivery_id: string;
  recipient_user_id: string;
  kind: DeliveryKind;
  payload: string;
}
interface InboxItem extends Delivery {
  group_id: string;
  founder_user_id: string;
  committer_user_id?: string;
  epoch: number;
  leaf_user_ids: Roster;
  invitation_id: string | null;
  package_id: string | null;
}
interface Packet {
  epoch: number;
  encrypted_sender_data: string;
  ciphertext: string;
}
interface Receipt {
  group_id: string;
  message_id: string;
  transcript_index: number;
}
type ArchivePacket = Packet & Receipt;
interface Batch {
  active_epoch: number;
  accepted: number;
  limit: number;
  messages: ArchivePacket[];
  revoked_device_ids: string[];
}
interface History {
  id: string;
  sender: string;
  text: string;
  epoch: number;
  index: number | null;
  failed?: true;
  accountSync?: "pending" | "synced" | HistoryUpload;
}
interface Publication {
  next: ReturnType<typeof snapshot>;
  body: {
    member_user_ids: string[];
    invitation_id: string | null;
    previous_message_count: number;
    rotation_token?: string;
    membership: { leaf_user_ids: Roster; deliveries: Delivery[] };
  };
}
interface Group {
  id: string;
  name: string;
  roster: Roster;
  state: ReturnType<typeof snapshot> | null;
  registered: boolean;
  history: History[];
  outbox: { id: string; packet: Packet } | null;
  publication: Publication | null;
}
export interface Invitation {
  invitation_id: string;
  group_id: string;
  group_name: string;
  inviter_user_id: string;
  inviter_account_id?: string;
  inviter_username?: string;
  invitee_user_id?: string | null;
  invitee_account_id?: string | null;
  invitee_username?: string;
  inviter_signing_public_key_b64?: string;
  policy?: GroupPolicy;
  status: "pending" | "accepted" | "claimed" | "completed" | "expired" | "declined";
}
interface ChatData {
  groups: Group[];
  applied: string[];
  pendingAcks?: Set<string>;
  offers: Map<string, {
    public: ReturnType<typeof encodePackage>;
    init: Uint8Array;
    leaf: Uint8Array;
    inviter?: { groupId: string; deviceId: string; signingPublicKey: string };
  }>;
}
export interface ChatView {
  groups: { id: string; name: string; epoch: number | null; members: string[]; canManage: boolean;
    policy: GroupPolicy | undefined; history: History[] }[];
  invitations: Invitation[];
  accounts?: { account_id: string; username: string }[];
  chatError?: string;
  rotationRetryAt?: number;
  personalHistory?: { version: number; messages: readonly PersonalMessage[]; error: string };
}

export class GroupEpochPending extends Error {
  constructor(readonly groupId: string, readonly epoch: number) {
    super("Waiting for the group epoch to advance.");
  }
}

const groups = "/api/groups/";
const invites = "/api/invitations";
const inbox = "/api/membership-inbox";
const rotationRequestTimeout = 5_000;
const rotationRetryDelay = 500;
const groupPath = (id: string) => groups + encodeURIComponent(id);
const nonempty = (roster: Roster): string[] => roster.filter((id): id is string => id !== null);
const initial = (): ChatData => ({ groups: [], applied: [], offers: new Map() });
type Save = () => Promise<void>;

function newGroup(id: string, name: string, state: ManagedGroupState, roster: Roster, registered: boolean): Group {
  return { id, name, roster, state: snapshot(state), registered, history: [], outbox: null, publication: null };
}

function validateRoster(state: ManagedGroupState, roster: Roster, deviceId: string): void {
  if (roster[state.ownLeafIndex] !== deviceId || roster.length !== state.memberSigningKeys.length
      || new Set(nonempty(roster)).size !== nonempty(roster).length
      || roster.some((id, index) => (id === null) !== (state.memberSigningKeys[index] === null))) {
    throw new Error("Membership delivery does not match the applied group state.");
  }
}

function membershipConflict(error: unknown): boolean {
  return error instanceof BrowserAuthError && error.archiveRejection === "epoch-changed";
}

function equalEpochConflict(error: unknown): boolean {
  return error instanceof BrowserAuthError
    && ["epoch-changed", "rotation-turn", "removal-required"].includes(error.archiveRejection ?? "");
}

function transientRequestFailure(error: unknown): boolean {
  if (error instanceof BrowserAuthError) return error.status >= 500;
  return error instanceof TypeError || (error instanceof DOMException && error.name === "TimeoutError");
}

function validateTransitionRoster(current: Roster, next: Roster, commit: SignedCommit): void {
  const proposal = commit.proposals[0];
  const expected = [...current];
  if (proposal?.action === "add" && proposal.invitee) {
    expected.push(new TextDecoder("utf-8", { fatal: true }).decode(proposal.invitee.credential));
  } else if (proposal?.action === "remove" && proposal.targetLeafIndex !== null) {
    expected[proposal.targetLeafIndex] = null;
  }
  if (next.length !== expected.length || expected.some((device, index) => device !== next[index])) {
    throw new Error("Membership roster does not match the signed Commit.");
  }
}

export class GroupChat {
  private personalHistory?: PersonalHistory;
  private invitations: Invitation[] = [];
  private accounts: ChatView["accounts"];
  private activeSync: Promise<ChatView> | undefined;
  private syncAgain = false;
  private rotationRetries = new Map<string, number>();

  private constructor(
    private readonly deviceId: string, private readonly account: string, private readonly security: ClientSecurity,
  ) {}

  static async open(account: string, deviceId: string | null): Promise<GroupChat> {
    if (!deviceId) throw new Error("Enroll this browser before opening chat.");
    return new GroupChat(deviceId, account, await loadDeviceSecurity(account, deviceId));
  }

  async unlockHistory(passphrase: string): Promise<void> {
    await this.run(async () => {
      this.personalHistory = await PersonalHistory.unlock(this.account, passphrase);
    });
  }

  async recoverHistory(secret: string): Promise<void> {
    await this.run(async () => {
      this.personalHistory = await PersonalHistory.recover(this.account, secret);
    });
  }

  historyRecoverySecret(): Promise<string> {
    if (!this.personalHistory) throw new Error("Unlock personal history first.");
    return this.personalHistory.recoverySecret();
  }

  async rotateHistory(): Promise<void> {
    await this.run(async () => {
      if (!this.personalHistory) throw new Error("Unlock personal history first.");
      try {
        await this.personalHistory.rotate();
      } catch (error) {
        if (error instanceof BrowserAuthError && error.status === 409) await this.personalHistory.refresh();
        throw error;
      }
    });
  }

  private run<T>(use: (data: ChatData, save: Save) => Promise<T>): Promise<T> {
    return withChatStore(this.deviceId, initial, use);
  }

  async create(name: string, id: string = crypto.randomUUID()): Promise<string> {
    return this.run(async (data, save) => {
      let group = data.groups.find((entry) => entry.id === id);
      if (group) {
        if (group.name !== name) throw new Error("The saved group has a different name.");
      } else {
        const state = this.security.createGroup(id, name);
        group = newGroup(id, name, state, [this.deviceId], false);
        data.groups.push(group);
        await save();
      }
      await this.register(group, save);
      return group.id;
    });
  }

  invite(groupId: string, target: string, policy: GroupPolicy | undefined): Promise<void> {
    return request(groupPath(groupId) + "/invitations", "POST",
      policy === "equal-member" ? { invitee_account_id: target } : { invitee_user_id: target });
  }

  inviteFriend(groupId: string, accountId: string): Promise<void> {
    return request(groupPath(groupId) + "/invitations/friends/" + encodeURIComponent(accountId), "POST");
  }

  decline(invitation: Invitation): Promise<void> {
    return request(invites + "/" + invitation.invitation_id + "/decision", "PUT", { decision: "decline" });
  }

  async accept(invitation: Invitation): Promise<void> {
    await this.run(async (data, save) => {
      const invitationId = invitation.invitation_id;
      let offer = data.offers.get(invitationId);
      if (!offer) {
        const [key] = this.security.generateKeyPackages();
        if (!key) throw new Error("Could not generate an invitation key package.");
        offer = { public: encodePackage(key.publicPackage), init: key.privatePackage.initPrivateKey, leaf: key.privatePackage.leafPrivateKey };
        if (invitation.policy === "equal-member") {
          if (!invitation.inviter_signing_public_key_b64) throw new Error("Missing invitation signing identity.");
          offer.inviter = { groupId: invitation.group_id, deviceId: invitation.inviter_user_id,
            signingPublicKey: invitation.inviter_signing_public_key_b64 };
        }
        data.offers.set(invitationId, offer);
        await save();
      }
      await request(invites + "/" + invitationId + "/decision", "PUT", { decision: "accept", key_package: offer.public });
    });
  }

  async enroll(invitation: Invitation): Promise<void> {
    await this.run(async (data, save) => {
      const { group, state } = await this.prepareTransition(data, invitation.group_id, save);
      const claim = await request<{ key_package: ReturnType<typeof encodePackage>; invitee_user_id?: string }>(
        invites + "/" + invitation.invitation_id + "/claim", "POST",
      );
      const device = claim.invitee_user_id ?? invitation.invitee_user_id;
      if (!device || (invitation.invitee_user_id && device !== invitation.invitee_user_id)) {
        throw new Error("The claimed package does not match the accepting device.");
      }
      const result = await this.security.addMember(state, decodePackage(claim.key_package), await this.identity(device));
      await this.stage(group, result.state, result.commit, [...group.roster, device], save,
        { id: invitation.invitation_id, recipient: device, welcome: result.welcome });
    });
  }

  async remove(groupId: string, deviceId: string): Promise<void> {
    await this.run(async (data, save) => {
      const { group, state } = await this.prepareTransition(data, groupId, save);
      await this.removeFromRoster(group, state, deviceId, save);
    });
  }

  async send(groupId: string, text: string): Promise<void> {
    await this.run(async (data, save) => {
      await this.syncData(data, save);
      await this.sendText(this.find(data, groupId), text, save);
    });
  }

  async recoverSend(groupId: string, failedId: string): Promise<void> {
    await this.run(async (data, save) => {
      await this.syncData(data, save);
      const group = this.find(data, groupId);
      const failed = group.history.find((item) => item.id === failedId && item.failed && item.index === null);
      if (failed) await this.sendText(group, failed.text, save, failed);
    });
  }

  private async sendText(group: Group, text: string, save: Save, failed?: History): Promise<void> {
    if (!group.state) throw new Error("Membership in this group has ended.");
    const status = await this.drain(group, save);
    const saved = group.state;
    if (status.revoked_device_ids.length || status.active_epoch !== saved.epoch || status.accepted >= status.limit
        || (failed && saved.epoch <= failed.epoch)) {
      throw new GroupEpochPending(group.id, saved.epoch);
    }
    const { envelope, state } = this.security.encryptMessage(restore(saved), text);
    const id = crypto.randomUUID();
    group.outbox = { id, packet: {
      epoch: envelope.epoch, ciphertext: base64(envelope.ciphertext), encrypted_sender_data: base64(envelope.encryptedSenderData),
    } };
    group.state = snapshot(state);
    if (failed) group.history = group.history.filter((item) => item !== failed);
    group.history.push({ id, sender: this.deviceId, text, epoch: state.epoch, index: null });
    await save();
    await this.flush(group, save);
    if (group.history.find((item) => item.id === id)?.failed) {
      throw new Error("The epoch stopped accepting messages before this send. Sync to recover it.");
    }
    await this.syncGroup(group, save);
  }

  sync(): Promise<ChatView> {
    if (this.activeSync) {
      this.syncAgain = true;
    } else {
      this.activeSync = this.reconcile();
    }
    return this.activeSync;
  }

  private async reconcile(): Promise<ChatView> {
    try {
      let view: ChatView;
      do {
        this.syncAgain = false;
        view = await this.syncOnce();
      } while (this.syncAgain);
      return view;
    } finally {
      this.activeSync = undefined;
    }
  }

  private syncOnce(): Promise<ChatView> {
    return this.run(async (data, save) => {
      let chatError = "";
      try {
        await this.syncData(data, save);
        this.invitations = await request<Invitation[]>(invites);
        if (data.groups.some((group) => group.state?.policy === "equal-member")) {
          this.accounts = await request<ChatView["accounts"]>("/api/browser/accounts");
        }
      } catch (error) {
        if (error instanceof BrowserAuthError && error.status === 401) throw error;
        if (transientRequestFailure(error)) {
          for (const group of this.rotationRetries.keys()) this.deferRotation(group);
        } else {
          this.rotationRetries.clear();
        }
        chatError = error instanceof Error ? error.message : "Could not sync group chat.";
      }
      const personalHistory = this.personalHistory;
      let historyError = "";
      if (personalHistory) {
        try {
          await this.syncPersonalHistory(personalHistory, data, save);
        } catch (error) {
          historyError = error instanceof Error ? error.message : "Could not sync personal history.";
        }
      }
      const rotationRetryAt = Math.min(...this.rotationRetries.values());
      return {
        groups: data.groups.map((group) => ({
          id: group.id, name: group.name, epoch: group.state?.epoch ?? null, members: nonempty(group.roster),
          canManage: this.canManage(group), policy: group.state?.policy,
          history: [...group.history].sort((a, b) => (a.index ?? Infinity) - (b.index ?? Infinity)),
        })),
        invitations: this.invitations,
        ...(this.accounts ? { accounts: this.accounts } : {}),
        ...(Number.isFinite(rotationRetryAt) ? { rotationRetryAt } : {}),
        chatError,
        ...(personalHistory ? {
          personalHistory: { version: personalHistory.version, messages: personalHistory.messages, error: historyError },
        } : {}),
      };
    });
  }

  private find(data: ChatData, id: string): Group {
    const group = data.groups.find((entry) => entry.id === id);
    if (!group) throw new Error("This group is unavailable on this device.");
    return group;
  }

  private async identity(id: string) {
    const peers = await request<{ user_id: string; signing_public_key_b64: string }[]>("/api/users");
    const match = peers.find((peer) => peer.user_id === id);
    if (!match) throw new Error("Membership signing identity is unavailable.");
    return { credential: new TextEncoder().encode(id), signingPublicKey: unbase64(match.signing_public_key_b64) };
  }

  private async register(group: Group, save: Save): Promise<void> {
    if (group.registered) return;
    if (!group.state) throw new Error("Missing initial group state.");
    const state = restore(group.state);
    await request(groupPath(group.id), "PUT", {
      group_name: group.name,
      ...(state.policy === "equal-member" ? {
        policy: state.policy, founder_leaf_public_key: base64(state.ratchetTree.getLeaf(0).publicKey),
      } : {}),
    });
    group.registered = true;
    await save();
  }

  private async flush(group: Group, save: Save): Promise<void> {
    if (!group.outbox) return;
    const { id, packet } = group.outbox;
    const entry = group.history.find((item) => item.id === id);
    if (!entry) throw new Error("Missing local outbox entry.");
    try {
      const receipt = await request<Receipt>(groupPath(group.id) + "/messages/" + id, "PUT", packet);
      if (receipt.message_id !== id || receipt.group_id !== group.id
          || !Number.isSafeInteger(receipt.transcript_index) || receipt.transcript_index < 1) {
        throw new Error("The message receipt did not match the saved send.");
      }
      entry.index = receipt.transcript_index;
      entry.accountSync = "pending";
    } catch (error) {
      if (!(error instanceof BrowserAuthError)
          || !["epoch-closed", "epoch-full", "removal-required"].includes(error.archiveRejection ?? "")) throw error;
      entry.failed = true;
    }
    group.outbox = null;
    await save();
  }

  private async drain(group: Group, save: Save): Promise<Batch> {
    const saved = group.state;
    if (!saved) throw new Error("Missing epoch state.");
    const batch = await request<Batch>(groupPath(group.id) + "/epochs/" + saved.epoch + "/messages");
    let state = restore(saved);
    for (const packet of batch.messages.sort((a, b) => a.transcript_index - b.transcript_index)) {
      if (packet.epoch !== state.epoch || packet.group_id !== group.id) throw new Error("Unexpected archive packet.");
      if (group.history.some((entry) => entry.id === packet.message_id)) continue;
      const decoded = this.security.decryptMessage(state, {
        groupId: group.id, epoch: packet.epoch,
        ciphertext: unbase64(packet.ciphertext), encryptedSenderData: unbase64(packet.encrypted_sender_data),
      });
      const sender = group.roster[decoded.senderLeafIndex];
      if (!sender) throw new Error("Message sender has no active leaf.");
      state = decoded.state;
      group.state = snapshot(state);
      group.history.push({ id: packet.message_id, sender, text: decoded.plaintext,
        index: packet.transcript_index, epoch: packet.epoch, accountSync: "pending" });
      await save();
    }
    return batch;
  }

  private accepted(group: Group, epoch: number): number {
    return group.history.filter((item) => item.epoch === epoch && item.index !== null).length;
  }

  private canManage(group: Group): boolean {
    return group.state !== null && group.roster[group.state.ownLeafIndex] === this.deviceId
      && (group.state.policy === "equal-member" || group.state.ownLeafIndex === 0);
  }

  private async prepareTransition(data: ChatData, groupId: string, save: Save) {
    await this.syncMembership(data, save);
    const group = this.find(data, groupId);
    if (!group.state || !this.canManage(group)) throw new Error("This device cannot advance the group epoch.");
    const batch = await this.drain(group, save);
    if (group.publication || batch.active_epoch !== group.state.epoch
        || batch.accepted !== this.accepted(group, group.state.epoch)) {
      throw new Error("Sync the current group epoch before changing membership.");
    }
    return { group, state: restore(group.state) };
  }

  private async removeFromRoster(group: Group, state: ManagedGroupState, deviceId: string, save: Save): Promise<void> {
    const result = await this.security.removeMember(state, group.roster.indexOf(deviceId));
    const roster = group.roster.map((id) => id === deviceId ? null : id);
    await this.stage(group, result.state, result.commit, roster, save);
  }

  private async stage(
    group: Group, next: ManagedGroupState, commit: SignedCommit, roster: Roster, save: Save,
    transition?: { id: string; recipient: string; welcome: Welcome } | { rotationToken: string },
  ): Promise<void> {
    const addition = transition && "id" in transition ? transition : undefined;
    const rotation = commit.proposals[0]?.action === "rotate";
    const payload = encodeCommit(commit);
    const deliveries: Delivery[] = nonempty(group.roster).map((id) => ({
      delivery_id: crypto.randomUUID(), recipient_user_id: id,
      kind: !roster.includes(id) ? "removed" : rotation ? "rotation" : "commit",
      payload: roster.includes(id) || next.policy === "equal-member" ? payload : "",
    }));
    if (addition) {
      deliveries.push({ delivery_id: crypto.randomUUID(), recipient_user_id: addition.recipient,
        kind: "welcome", payload: encodeWelcome(addition.welcome) });
    }
    group.publication = { next: snapshot(next), body: {
      member_user_ids: nonempty(roster), invitation_id: addition?.id ?? null,
      previous_message_count: this.accepted(group, next.epoch - 1),
      membership: { leaf_user_ids: roster, deliveries },
      ...(transition && "rotationToken" in transition ? { rotation_token: transition.rotationToken } : {}),
    } };
    await save();
    await this.publish(group, save);
  }

  private async publish(group: Group, save: Save): Promise<void> {
    const staged = group.publication;
    if (!staged) return;
    const rotation = staged.next.policy === "equal-member"
      && staged.body.membership.deliveries.some((delivery) => delivery.kind === "rotation");
    try {
      await request(groupPath(group.id) + "/epochs/" + staged.next.epoch, "PUT", staged.body,
        rotation ? AbortSignal.timeout(rotationRequestTimeout) : undefined);
    } catch (error) {
      if (error instanceof BrowserAuthError
          && ["epoch-changed", "removal-required", "publication-upgrade", "rotation-turn"].includes(error.archiveRejection ?? "")) {
        group.publication = null;
        await save();
      }
      if (rotation && transientRequestFailure(error)) {
        this.deferRotation(group.id);
        return;
      }
      throw error;
    }
    group.roster = staged.body.membership.leaf_user_ids;
    group.state = staged.next;
    group.publication = null;
    this.rotationRetries.delete(group.id);
    await save();
  }

  private async apply(data: ChatData, item: InboxItem, save: Save): Promise<void> {
    if (!data.applied.includes(item.delivery_id)) {
      const group = data.groups.find((entry) => entry.id === item.group_id);
      if (item.kind === "welcome") {
        const offer = [...data.offers.entries()].find(([, candidate]) => candidate.public.package_id === item.package_id);
        if (!offer || group?.state) return;
        const [invitation, key] = offer;
        const inviter = key.inviter;
        const publisher = item.committer_user_id ?? item.founder_user_id;
        if (inviter && (item.invitation_id !== invitation || item.group_id !== inviter.groupId || publisher !== inviter.deviceId)) {
          throw new Error("Welcome does not match the accepted invitation.");
        }
        const identity = inviter ? {
          credential: new TextEncoder().encode(inviter.deviceId), signingPublicKey: unbase64(inviter.signingPublicKey),
        } : await this.identity(publisher);
        const joined = await this.security.joinGroup(decodeWelcome(item.payload),
          new PrivateKeyPackage(key.public.package_id, key.init, key.leaf), identity, {
            groupId: item.group_id, epoch: item.epoch, ownLeafIndex: item.leaf_user_ids.indexOf(this.deviceId),
            senderLeafIndex: item.leaf_user_ids.indexOf(publisher),
          });
        if (joined.policy !== (inviter ? "equal-member" : "legacy")) {
          throw new Error("Welcome does not match the invitation policy.");
        }
        validateRoster(joined, item.leaf_user_ids, this.deviceId);
        const joinedGroup = newGroup(joined.groupId, joined.title, joined, item.leaf_user_ids, true);
        if (group) joinedGroup.history = group.history;
        data.groups = data.groups.filter((entry) => entry !== group).concat(joinedGroup);
        data.offers.delete(invitation);
      } else {
        const saved = group?.state;
        if (!group || !saved) return;
        if (item.epoch <= saved.epoch && (item.kind === "commit" || item.kind === "rotation")) {
          // This transition is already in the local durable snapshot.
        } else {
          if (item.epoch !== saved.epoch + 1) return;
          const batch = await this.drain(group, save);
          if (batch.active_epoch < item.epoch || batch.accepted !== this.accepted(group, saved.epoch)) return;
          const current = restore(group.state!);
          if (item.kind === "removed") {
            if (current.policy === "equal-member") {
              const commit = decodeCommit(item.payload);
              this.security.verifyRemoval(current, commit);
              validateTransitionRoster(group.roster, item.leaf_user_ids, commit);
            }
            group.state = null;
          } else {
            const commit = decodeCommit(item.payload);
            const updated = this.security.mergeCommit(current, await this.security.processCommit(current, commit));
            validateRoster(updated, item.leaf_user_ids, this.deviceId);
            validateTransitionRoster(group.roster, item.leaf_user_ids, commit);
            group.state = snapshot(updated);
          }
          group.roster = item.leaf_user_ids;
        }
      }
      data.applied.push(item.delivery_id);
      (data.pendingAcks ??= new Set()).add(item.delivery_id);
      await save();
    }
    await this.acknowledge(data, item.delivery_id, save);
  }

  private async acknowledge(data: ChatData, deliveryId: string, save: Save): Promise<void> {
    await request(inbox + "/" + deliveryId + "/ack", "PUT");
    if (data.pendingAcks?.delete(deliveryId)) await save();
  }

  private deferRotation(groupId: string, delay = rotationRetryDelay): void {
    this.rotationRetries.set(groupId, performance.now() + Math.max(100, Math.min(delay, 10_000)));
  }

  private rotationReady(group: Group, state: ManagedGroupState, batch: Batch): boolean {
    validateRoster(state, group.roster, this.deviceId);
    if (state.groupId !== group.id || !state.epochSecrets || state.transcriptHash.length !== 32
        || base64(state.requireActiveSigningKey(state.ownLeafIndex)) !== base64(this.security.signingPublicKey)) {
      throw new Error("The current group state does not match this device.");
    }
    if (batch.limit !== EPOCH_MESSAGE_LIMIT || batch.accepted !== EPOCH_MESSAGE_LIMIT || !state.rotationDue) return false;

    const saved = new Map(group.history.filter((message) => message.epoch === state.epoch && message.index !== null)
      .map((message) => [message.id, message.index]));
    const archived = new Set<string>();
    const archiveIndices = new Set<number>();
    for (const message of batch.messages) {
      if (!Number.isSafeInteger(message.transcript_index) || message.transcript_index < 1
          || saved.get(message.message_id) !== message.transcript_index) return false;
      archived.add(message.message_id);
      archiveIndices.add(message.transcript_index);
    }
    // An archive response may repeat a delivery. Only distinct, locally applied receipts count.
    return saved.size === EPOCH_MESSAGE_LIMIT && archived.size === EPOCH_MESSAGE_LIMIT
      && archiveIndices.size === EPOCH_MESSAGE_LIMIT;
  }

  private async requestRotation(group: Group, state: ManagedGroupState): Promise<string | null> {
    let turn: { token: string | null; retry_after_ms: number };
    try {
      turn = await request(groupPath(group.id) + "/epochs/" + state.epoch + "/rotation", "POST",
        { transcript_hash: base64(state.transcriptHash) }, AbortSignal.timeout(rotationRequestTimeout));
    } catch (error) {
      if (!transientRequestFailure(error)) throw error;
      this.deferRotation(group.id);
      return null;
    }
    if (turn.token === null && Number.isSafeInteger(turn.retry_after_ms) && turn.retry_after_ms > 0) {
      this.deferRotation(group.id, turn.retry_after_ms);
      return null;
    }
    if (typeof turn.token !== "string" || !turn.token) throw new Error("Invalid rotation authorization.");
    return turn.token;
  }

  private async syncGroup(group: Group, save: Save): Promise<void> {
    if (!group.state) this.rotationRetries.delete(group.id);
    while (group.state && !group.publication) {
      const batch = await this.drain(group, save);
      this.rotationRetries.delete(group.id);
      const state = restore(group.state);
      const equal = state.policy === "equal-member";
      if (!this.canManage(group)) return;
      if (state.epoch !== batch.active_epoch || batch.accepted !== this.accepted(group, state.epoch)) {
        if (equal && (state.epoch < batch.active_epoch || batch.accepted === EPOCH_MESSAGE_LIMIT)) {
          this.deferRotation(group.id);
        }
        return;
      }
      const [revoked] = batch.revoked_device_ids;
      try {
        if (revoked) {
          await this.removeFromRoster(group, state, revoked, save);
        } else if (batch.accepted >= batch.limit) {
          let rotationToken: string | null = null;
          if (equal) {
            if (!this.rotationReady(group, state, batch)) {
              this.deferRotation(group.id);
              return;
            }
            rotationToken = await this.requestRotation(group, state);
            if (!rotationToken) return;
          }
          const result = await this.security.rotateEpoch(state);
          await this.stage(group, result.state, result.commit, group.roster, save,
            rotationToken ? { rotationToken } : undefined);
        } else {
          return;
        }
      } catch (error) {
        if (equal && equalEpochConflict(error)) {
          this.deferRotation(group.id);
          return;
        }
        if (!membershipConflict(error)) throw error;
        this.syncAgain = true;
        return;
      }
    }
  }

  private async syncMembership(data: ChatData, save: Save): Promise<void> {
    for (const id of data.pendingAcks ?? []) await this.acknowledge(data, id, save);
    for (const group of data.groups) {
      await this.register(group, save);
      try {
        await this.publish(group, save);
      } catch (error) {
        if (group.state?.policy === "equal-member" && equalEpochConflict(error)) {
          this.deferRotation(group.id);
        } else if (!membershipConflict(error)) {
          throw error;
        }
      }
      await this.flush(group, save);
    }
    const deliveries = await request<InboxItem[]>(inbox);
    for (const item of deliveries.sort((a, b) => a.epoch - b.epoch)) await this.apply(data, item, save);
  }

  private async syncData(data: ChatData, save: Save): Promise<void> {
    await this.syncMembership(data, save);
    for (const group of data.groups) await this.syncGroup(group, save);
  }

  private async syncPersonalHistory(history: PersonalHistory, data: ChatData, save: Save): Promise<void> {
    await history.refresh();
    for (const group of data.groups) {
      for (const entry of group.history) {
        if (entry.index === null || entry.accountSync === "synced") continue;
        if (!entry.accountSync || entry.accountSync === "pending") {
          entry.accountSync = await history.encrypt({
            id: entry.id, group: group.id, title: group.name, sender: entry.sender, text: entry.text, index: entry.index,
          });
          await save();
        }
        await history.upload(entry.accountSync);
        entry.accountSync = "synced";
        await save();
      }
    }
    await history.restore();
  }
}
