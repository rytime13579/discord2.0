import type {MessagePayload, RealTrace, Snapshot} from "./protocol";

type Sender = {
  member: string | null;
  nextGeneration: number;
  initialChain: string | null;
  groupContext: string | null;
};
type Step = {messageId: string; leaf: number; trace: RealTrace};
export type EpochDerivation = {
  rootPathSecret: string | null;
  epochSeed: string | null;
  encryptionSecret: string | null;
  senders: ReadonlyMap<number, Sender>;
  steps: readonly Step[];
};
export type DerivationHistory = ReadonlyMap<number, EpochDerivation>;

const epochLimit = 12;
const stepLimit = 64;
const emptySender: Sender = {member: null, nextGeneration: 0, initialChain: null, groupContext: null};
const emptyEpoch: EpochDerivation = {
  rootPathSecret: null, epochSeed: null, encryptionSecret: null, senders: new Map(), steps: [],
};

function remember(history: DerivationHistory, epoch: number, record: EpochDerivation): DerivationHistory {
  const updated = new Map(history).set(epoch, record);
  if (updated.size > epochLimit) updated.delete(Math.min(...updated.keys()));
  return updated;
}

export function recordDerivationSnapshot(history: DerivationHistory, snapshot: Snapshot): DerivationHistory {
  const current = history.get(snapshot.epoch) ?? emptyEpoch;
  const {epoch_trace: trace} = snapshot;
  const senders = new Map(current.senders);
  for (const node of snapshot.nodes) {
    if (node.leaf_index === null || !node.occupied) continue;
    const sender = senders.get(node.leaf_index) ?? emptySender;
    senders.set(node.leaf_index, {...sender, member: node.member_id,
      nextGeneration: Math.max(sender.nextGeneration, node.next_generation ?? 0)});
  }
  for (const chain of trace?.sender_chains ?? []) {
    const sender = senders.get(chain.sender_leaf) ?? emptySender;
    senders.set(chain.sender_leaf, {...sender,
      initialChain: sender.initialChain ?? chain.value, groupContext: sender.groupContext ?? chain.group_context});
  }
  return remember(history, snapshot.epoch, {...current, senders,
    rootPathSecret: current.rootPathSecret ?? trace?.root_path_secret ?? null,
    epochSeed: current.epochSeed ?? trace?.epoch_seed ?? null,
    encryptionSecret: current.encryptionSecret ?? trace?.encryption_secret ?? null});
}

export function recordDerivationMessage(history: DerivationHistory, frame: MessagePayload): DerivationHistory {
  const {sender_leaf: leaf, generation, trace} = frame;
  if (leaf === null || generation === null) return history;
  const current = history.get(frame.epoch) ?? emptyEpoch;
  const sender = current.senders.get(leaf) ?? emptySender;
  const nextGeneration = Math.max(sender.nextGeneration, generation + 1);
  let steps = current.steps;
  let {initialChain, groupContext} = sender;
  if (trace?.kind === "real" && trace.input_chain.generation === generation
      && trace.next_chain.generation === generation + 1) {
    const duplicate = steps.some(step => step.messageId === frame.message_id
      || (step.leaf === leaf && step.trace.input_chain.generation === generation));
    if (duplicate) return history;
    steps = [...steps, {messageId: frame.message_id, leaf, trace}].slice(-stepLimit);
    if (generation === 0 && trace.initial_chain_context !== undefined) {
      initialChain ??= trace.input_chain.value;
      groupContext ??= trace.initial_chain_context;
    }
  }
  const senders = new Map(current.senders).set(leaf, {...sender, nextGeneration, initialChain, groupContext});
  return remember(history, frame.epoch, {...current, senders, steps});
}
