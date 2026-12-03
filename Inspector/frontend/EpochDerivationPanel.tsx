import {useState} from "react";
import type {EpochDerivation} from "./derivationHistory";
import type {Peer} from "./useProtocolFeed";

const missing = "Not captured";

function Value({label, value}: {label: string; value?: string | null}) {
  return <div className="visual-step"><span>{label}</span>
    {value == null ? <strong className="derivation-missing">{missing}</strong> : <code>{value}</code>}
  </div>;
}

function GenerationGap({first, last}: {first: number; last: number}) {
  if (last < first) return null;
  return <p className="derivation-gap">{first === last ? `Generation ${first}` : `Generations ${first}–${last}`} · {missing}</p>;
}

function Generations({epoch, leaf}: {epoch?: EpochDerivation; leaf: number | null}) {
  const sender = leaf === null ? undefined : epoch?.senders.get(leaf);
  const steps = (epoch?.steps ?? []).filter(step => step.leaf === leaf).map(step => step.trace)
    .sort((a, b) => a.input_chain.generation - b.input_chain.generation);
  const lastExpected = (sender?.nextGeneration ?? 0) - 1;
  return <div className="derivation-generations">
    <h3>Observed generations</h3>
    {!steps.length && lastExpected < 0 && <p>{missing}</p>}
    {steps.map((step, index) => {
      const generation = step.input_chain.generation;
      const previous = steps[index - 1]?.next_chain;
      const linked = previous?.generation === generation;
      return <div key={generation}>
        <GenerationGap first={previous?.generation ?? 0} last={generation - 1}/>
        {linked && <p className="derivation-link">↓ {previous.value === step.input_chain.value
          ? `Next chain matches generation ${generation} input` : `Next chain differs from generation ${generation} input`}</p>}
        <article className="visual-trace-card derivation-generation" aria-label={`Generation ${generation}`}>
          <h4>Generation {generation}</h4>
          <Value label={`Input chain secret · Generation ${generation}`} value={step.input_chain.value}/>
          <div className="visual-step-arrow">↓ Ratchet step</div>
          <div className="derivation-outputs">
            <Value label="Message key" value={step.message_key}/>
            <Value label="Effective nonce" value={step.effective_nonce}/>
            <Value label={`Next chain secret · Generation ${step.next_chain.generation}`} value={step.next_chain.value}/>
          </div>
        </article>
      </div>;
    })}
    <GenerationGap first={steps.at(-1)?.next_chain.generation ?? 0} last={lastExpected}/>
  </div>;
}

export function EpochDerivationPanel({peer, names}: {peer?: Peer; names: Map<string, string>}) {
  const [pinnedEpoch, setPinnedEpoch] = useState<number | null>(null);
  const [selectedLeaf, setSelectedLeaf] = useState<number | null>(null);
  const liveEpoch = peer?.snapshot?.epoch;
  const traceEpoch = pinnedEpoch ?? liveEpoch;
  const epochs = new Set(peer?.derivations.keys());
  if (pinnedEpoch !== null) epochs.add(pinnedEpoch);
  const epoch = traceEpoch === undefined ? undefined : peer?.derivations.get(traceEpoch);
  const leaves = [...(epoch?.senders.keys() ?? [])].sort((a, b) => a - b);
  const leaf = selectedLeaf !== null && leaves.includes(selectedLeaf) ? selectedLeaf : leaves[0] ?? null;
  const sender = leaf === null ? undefined : epoch?.senders.get(leaf);

  return <section className="visual-panel derivation-panel" aria-labelledby="epoch-derivation-title">
    <h2 id="epoch-derivation-title">Epoch and Sender Chain Derivation</h2>
    <p>Recorded derivation trace. The forward-secrecy demo uses the later-state capture in Transcript inspector.</p>
    <dl className="derivation-epochs">
      <div><dt>Live epoch</dt><dd>{liveEpoch ?? "—"}</dd></div>
      <div><dt>Trace epoch</dt><dd>{traceEpoch ?? "—"}</dd></div>
    </dl>
    <div className="derivation-controls">
      <label>Trace epoch <select value={pinnedEpoch ?? ""} disabled={!epochs.size}
        onChange={event => setPinnedEpoch(event.target.value === "" ? null : Number(event.target.value))}>
        <option value="">Follow live epoch</option>
        {[...epochs].sort((a, b) => b - a).map(item => <option key={item} value={item}>Epoch {item}</option>)}
      </select></label>
      <button type="button" onClick={() => setPinnedEpoch(null)} disabled={pinnedEpoch === null}>Return to live epoch</button>
      <label>Sender <select value={leaf ?? ""} disabled={leaf === null}
        onChange={event => setSelectedLeaf(Number(event.target.value))}>
        {leaf === null && <option value="">{missing}</option>}
        {leaves.map(index => {
          const member = epoch?.senders.get(index)?.member;
          return <option key={index} value={index}>{member ? `${names.get(member) ?? member} · Leaf ${index}` : `Leaf ${index}`}</option>;
        })}
      </select></label>
    </div>
    <div className="derivation-flow">
      <Value label="Root path secret" value={epoch?.rootPathSecret}/>
      <div className="visual-step-arrow">↓ Commit transition uses the commit secret, previous initialization secret, and Commit body</div>
      <Value label="Epoch seed" value={epoch?.epochSeed}/>
      <div className="visual-step-arrow">↓ Epoch key schedule</div>
      <Value label="Epoch encryption secret" value={epoch?.encryptionSecret}/>
      <div className="derivation-inputs">
        <Value label="Sender leaf index" value={leaf?.toString()}/>
        <Value label="Group context (hex)" value={sender?.groupContext}/>
      </div>
      <div className="visual-step-arrow">↓ Direct sender chain derivation</div>
      <Value label="Initial chain secret · Generation 0" value={sender?.initialChain}/>
    </div>
    <Generations epoch={epoch} leaf={leaf}/>
  </section>;
}
