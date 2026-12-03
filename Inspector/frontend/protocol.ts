export type Identity = {id: string; display_name: string};
export type TreeNode = {
  id: number; parent_id: number | null; left_id: number | null; right_id: number | null;
  leaf_index: number | null; occupied: boolean | null; member_id: string | null;
  public_key_fingerprint: string | null; has_private_key: boolean; next_generation: number | null;
};
export type SenderChain = {sender_leaf: number; generation: 0; value: string | null; group_context: string | null};
type EpochTrace = {
  root_path_secret: string | null; epoch_seed?: string | null; encryption_secret: string | null; sender_chains: SenderChain[];
};
export type Snapshot = {
  client: Identity; group: Identity; epoch: number; root_id: number | null; nodes: TreeNode[]; epoch_trace?: EpochTrace;
};
type Chain = {generation: number; value: string};
type RatchetStep = {input_chain: Chain; next_chain: Chain; message_key: string};
export type RealTrace = RatchetStep & {kind: "real"; effective_nonce: string; initial_chain_context?: string};
export type Trace = RealTrace | (RatchetStep & {kind: "synthetic"; nonce: string});
type Envelope = {version: 1; stream_id: string; sequence: number};
export type MessagePayload = {
  type: "message_sent" | "message_received"; group_id: string; message_id: string; epoch: number;
  sender_leaf: number | null; generation: number | null; transcript_index: number | null; trace?: Trace | null;
  client_id?: string; demo_message_key?: string;
};
export type Message = Envelope & MessagePayload;
type Epoch = Envelope & {
  type: "epoch_applied"; group_id: string; previous_epoch: number | null; epoch: number;
  client_id?: string; snapshot: Snapshot | null; changed_public_node_ids: number[] | null;
};
type Frame = Message | Epoch | (Envelope & {type: "snapshot"; snapshot: Snapshot; recent_messages?: MessagePayload[]})
  | (Envelope & {type: "error"; code: string; message: string});

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
const counter = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const numberOrNull = (v: unknown) => v === null || counter(v);
const string = (v: unknown): v is string => typeof v === "string";
const textOrNull = (v: unknown) => v === null || string(v);
const optionalText = (v: unknown) => v === undefined || string(v);
const identity = (v: unknown) => record(v) && string(v.id) && string(v.display_name);
const node = (v: unknown) => record(v) && counter(v.id) && numberOrNull(v.parent_id)
  && numberOrNull(v.left_id) && numberOrNull(v.right_id) && numberOrNull(v.leaf_index)
  && (v.occupied === null || typeof v.occupied === "boolean") && textOrNull(v.member_id)
  && textOrNull(v.public_key_fingerprint) && typeof v.has_private_key === "boolean" && numberOrNull(v.next_generation);
const initialChain = (v: unknown) => record(v) && counter(v.sender_leaf) && v.generation === 0
  && textOrNull(v.value) && textOrNull(v.group_context);
const epochTrace = (v: unknown) => record(v) && textOrNull(v.root_path_secret) && textOrNull(v.encryption_secret)
  && (v.epoch_seed === undefined || textOrNull(v.epoch_seed))
  && Array.isArray(v.sender_chains) && v.sender_chains.every(initialChain);
const snapshot = (v: unknown): v is Snapshot => record(v) && identity(v.client) && identity(v.group)
  && counter(v.epoch) && numberOrNull(v.root_id) && Array.isArray(v.nodes) && v.nodes.every(node)
  && (v.epoch_trace === undefined || epochTrace(v.epoch_trace));
const chain = (v: unknown) => record(v) && counter(v.generation) && string(v.value);
const trace = (v: unknown) => record(v) && chain(v.input_chain) && chain(v.next_chain) && string(v.message_key)
  && ((v.kind === "real" && string(v.effective_nonce) && optionalText(v.initial_chain_context))
    || (v.kind === "synthetic" && string(v.nonce)));
const message = (v: unknown): v is MessagePayload => record(v) && (v.type === "message_sent" || v.type === "message_received")
  && string(v.group_id) && string(v.message_id) && counter(v.epoch) && optionalText(v.client_id)
  && numberOrNull(v.sender_leaf) && numberOrNull(v.generation) && numberOrNull(v.transcript_index)
  && optionalText(v.demo_message_key) && (v.trace === undefined || v.trace === null || trace(v.trace));

export function parseFrame(data: unknown): Frame | null {
  if (!string(data)) return null;
  let frame: unknown;
  try { frame = JSON.parse(data); } catch { return null; }
  if (!record(frame) || frame.version !== 1 || !string(frame.stream_id) || !frame.stream_id
      || !counter(frame.sequence) || frame.sequence === 0) return null;
  switch (frame.type) {
    case "snapshot":
      return snapshot(frame.snapshot) && (frame.recent_messages === undefined
        || (Array.isArray(frame.recent_messages) && frame.recent_messages.every(message))) ? frame as Frame : null;
    case "error":
      return string(frame.code) && string(frame.message) ? frame as Frame : null;
    case "epoch_applied":
      return string(frame.group_id) && counter(frame.epoch) && numberOrNull(frame.previous_epoch) && optionalText(frame.client_id)
        && (frame.snapshot === null || snapshot(frame.snapshot))
        && (frame.changed_public_node_ids === null
          || (Array.isArray(frame.changed_public_node_ids) && frame.changed_public_node_ids.every(counter)))
        ? frame as Frame : null;
    case "message_sent":
    case "message_received":
      return message(frame) ? frame as Frame : null;
    default:
      return null;
  }
}
