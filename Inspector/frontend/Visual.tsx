import {useEffect, useState, type FormEvent} from "react";
import {EpochDerivationPanel} from "./EpochDerivationPanel";
import type {Snapshot, TreeNode} from "./protocol";
import {useClientDirectory, type DemoClient} from "./useClientDirectory";
import {useProtocolFeed, type ObservedMessage, type MessageTrace, type Peer} from "./useProtocolFeed";
import "./visual.css";

const unavailable = "Unavailable";

function nodeName(node: TreeNode, snapshot: Snapshot, names: Map<string, string>) {
  if (node.occupied === false) return "Vacant";
  if (node.member_id !== null) return names.get(node.member_id) ?? node.member_id;
  return node.id === snapshot.root_id ? "Root" : `Node ${node.id}`;
}

function positionTree(snapshot: Snapshot) {
  const nodes = new Map(snapshot.nodes.map(node => [node.id, node]));
  const positions = new Map<number, {x: number; y: number}>();
  const visited = new Set<number>();
  let columns = 0;
  let rows = 0;

  function visit(id: number | null, level: number): number | null {
    if (id === null || visited.has(id)) return null;
    const node = nodes.get(id);
    if (!node) return null;
    visited.add(id);
    const left = visit(node.left_id, level + 1);
    const right = visit(node.right_id, level + 1);
    const x = left !== null && right !== null ? (left + right) / 2 : left ?? right ?? 70 + columns++ * 132;
    positions.set(id, {x, y: 52 + level * 94});
    rows = Math.max(rows, level + 1);
    return x;
  }

  visit(snapshot.root_id, 0);
  return {positions, width: Math.max(columns * 132 + 8, 300), height: rows * 94 + 8};
}

function RatchetTree({snapshot, names, changed, senderLeaf, selected, onSelect}: {
  snapshot: Snapshot; names: Map<string, string>; changed: number[]; senderLeaf: number | null;
  selected: number | null; onSelect: (id: number) => void;
}) {
  const {positions, width, height} = positionTree(snapshot);
  if (!positions.size) return <p className="visual-empty">This snapshot has no tree nodes.</p>;
  return <div className="visual-graph" role="region" aria-label="Scrollable public ratchet tree" tabIndex={0}>
    <div className="visual-canvas" style={{width, height}}>
      {snapshot.nodes.map(node => {
        const child = positions.get(node.id);
        const parent = node.parent_id === null ? null : positions.get(node.parent_id);
        if (!child || !parent) return null;
        const dx = child.x - parent.x, dy = child.y - parent.y;
        return <span key={node.id} className="visual-edge" aria-hidden="true"
          style={{left: parent.x, top: parent.y, width: Math.hypot(dx, dy), transform: `rotate(${Math.atan2(dy, dx)}rad)`}}/>;
      })}
      {snapshot.nodes.map(node => {
        const position = positions.get(node.id);
        if (!position) return null;
        const name = nodeName(node, snapshot, names);
        const updated = changed.includes(node.id);
        const sending = senderLeaf !== null && node.leaf_index === senderLeaf;
        return <button type="button" key={node.id} style={{left: position.x, top: position.y}}
          aria-pressed={selected === node.id}
          aria-label={[name, node.leaf_index === null ? `Node ${node.id}` : `Leaf ${node.leaf_index}`,
            updated && "Changed public tree node", sending && "Sending leaf"].filter(Boolean).join(", ")}
          className={`visual-node${node.occupied === false ? " vacant" : ""}${updated ? " changed" : ""}${sending ? " sending" : ""}`}
          onClick={() => onSelect(node.id)}>
          <strong>{name}</strong>
          <small>{node.leaf_index !== null
            ? node.occupied ? `Next gen ${node.next_generation ?? "—"}` : `Leaf ${node.leaf_index}`
            : node.public_key_fingerprint?.slice(0, 12) ?? "Blank key"}</small>
        </button>;
      })}
    </div>
  </div>;
}

function NodeDetails({node, snapshot, names}: {node: TreeNode; snapshot: Snapshot; names: Map<string, string>}) {
  return <><div className="visual-node-name">{nodeName(node, snapshot, names)}
    <span> · {node.leaf_index === null ? `Node ${node.id}` : `Leaf ${node.leaf_index}`}</span></div>
    <dl className="visual-facts">
      {node.member_id !== null && <div><dt>Member ID</dt><dd>{node.member_id}</dd></div>}
      <div><dt>Public tree key fingerprint</dt><dd>{node.public_key_fingerprint ?? unavailable}</dd></div>
      <div><dt>Local private key presence</dt><dd>{node.has_private_key ? "Held by this client" : "Absent"}</dd></div>
      {node.occupied && <div><dt>Next generation</dt><dd>{node.next_generation ?? unavailable}</dd></div>}
    </dl></>;
}

function TraceCard({side, name, observation, status, comparison}: {
  side: "Sender" | "Receiver"; name?: string; observation?: ObservedMessage; status?: string;
  comparison?: string;
}) {
  const trace = observation?.frame.trace;
  return <article className="visual-trace-card" aria-label={side + " trace" + (side === "Receiver" && name ? ` · ${name}` : "")}>
    <h3>{side}{name && ` · ${name}`}</h3>
    {!observation ? <p>{status}</p> : trace?.kind === "real" ? <>
      <div className="visual-step"><span>Input chain · Generation {trace.input_chain.generation}</span>
        <code>{trace.input_chain.value}</code></div>
      <div className="visual-step-arrow">↓ Ratchet step</div>
      <div className="visual-outputs">
        <div className="visual-step"><span>AES-GCM key</span><code>{trace.message_key}</code>
          <span>Effective nonce</span><code>{trace.effective_nonce}</code></div>
        <div className="visual-step"><span>Next chain · Generation {trace.next_chain.generation}</span>
          <code>{trace.next_chain.value}</code></div>
      </div>
      {comparison && <p className="visual-trace-match">{comparison}</p>}
    </> : <p>Real ratchet values unavailable.</p>}
  </article>;
}

function receiptStatus(peers: Peer[], member: string, epoch: number) {
  const known = peers.filter(peer => peer.snapshot?.client.id === member);
  const live = known.filter(peer => peer.status === "Live");
  if (live.some(peer => peer.epoch === epoch)) return "Awaiting receipt";
  if (known.some(peer => peer.status === "Removed from group")) return "Removed from group · Receipt not observed";
  if (known.length && known.every(peer => !peer.registered)) return "Offline · Receipt not observed";
  if (live.length && live.every(peer => peer.epoch !== null && peer.epoch < epoch)) return "Catching up · Receipt not observed";
  return "Receipt status unknown";
}

function observedKey(observation?: ObservedMessage) {
  const trace = observation?.frame.trace;
  return trace?.kind === "real" ? trace.message_key : undefined;
}

function MessageCards({message, peers, names}: {message: MessageTrace; peers: Peer[]; names: Map<string, string>}) {
  const {frame, sent, receipts, roster} = message;
  const senderLeaf = frame.sender_leaf ?? [...receipts.values()].find(item => item.frame.sender_leaf !== null)?.frame.sender_leaf;
  const sender = sent?.client.id ?? (senderLeaf == null ? undefined : roster?.get(senderLeaf));
  const eligible = roster && sender !== undefined;
  const receivers = new Set(eligible ? roster.values() : receipts.keys());
  if (sender !== undefined) receivers.delete(sender);
  const senderKey = observedKey(sent);
  const demoKey = sent?.frame.demo_message_key
    ?? [...receipts.values()].find(item => item.frame.demo_message_key)?.frame.demo_message_key;

  return <>
    {demoKey ? <label className="visual-message-key">Message key
      <input type="text" value={demoKey} readOnly spellCheck={false} autoComplete="off"/>
    </label> : <p>Message key unavailable.</p>}
    {!roster && <p>Roster unavailable for epoch {frame.epoch}. Showing observed receivers.</p>}
    {roster && !eligible && <p>Sender identity unavailable for this message. Showing observed receivers.</p>}
    <div className="visual-trace-grid">
      <TraceCard side="Sender" name={sent?.client.display_name ?? (sender && (names.get(sender) ?? sender))}
        observation={sent} status="Send event unavailable"/>
      {[...receivers].map(member => {
        const receipt = receipts.get(member);
        const receiverKey = observedKey(receipt);
        const comparison = senderKey !== undefined && receiverKey !== undefined
          ? senderKey === receiverKey ? "Message keys match." : "Message keys differ."
          : undefined;
        return <TraceCard key={member} side="Receiver" name={receipt?.client.display_name ?? names.get(member) ?? member}
          observation={receipt} status={receiptStatus(peers, member, frame.epoch)} comparison={comparison}/>;
      })}
    </div>
  </>;
}

function LiveSession({group, available}: {group: string; available: DemoClient[] | null}) {
  const {peers, messages, events} = useProtocolFeed(group, available);
  const [viewer, setViewer] = useState("");
  const [nodeId, setNodeId] = useState<number | null>(null);
  const [messageKey, setMessageKey] = useState("");
  const viewers = peers.filter(peer => peer.snapshot);
  const peer = viewers.find(item => item.alias === viewer) ?? viewers[0];
  const selectedAlias = peer?.alias;
  useEffect(() => {
    if (selectedAlias && !viewer) setViewer(selectedAlias);
  }, [selectedAlias, viewer]);
  const snapshot = peer?.snapshot;
  const pair = messages.find(message => message.key === messageKey) ?? messages[0];
  const message = pair?.frame;
  const names = new Map(viewers.flatMap(item => item.snapshot
    ? [[item.snapshot.client.id, item.snapshot.client.display_name]] : []));
  const selected = snapshot?.nodes.find(node => node.id === (nodeId ?? snapshot.root_id))
    ?? snapshot?.nodes.find(node => node.id === snapshot.root_id);

  return <>
    <div className="visual-stats" aria-live="polite">
      <div className="visual-stat"><span>Group</span><strong>{snapshot?.group.display_name ?? group}</strong></div>
      <div className="visual-stat"><span>Selected applied epoch</span><strong>{peer?.epoch ?? "—"}</strong></div>
      <div className="visual-stat"><span>Transcript index</span><strong>{message?.transcript_index == null ? "—" : "#" + message.transcript_index}</strong></div>
      <div className="visual-stat"><span>Occupied leaves</span><strong>{snapshot?.nodes.filter(node => node.occupied).length ?? "—"}</strong></div>
    </div>
    <div className="visual-layout">
      <div className="visual-tree-column">
        <section className="visual-panel">
          <div className="visual-panel-heading"><h2>Public ratchet tree</h2>
            <label>View as <select value={peer?.alias ?? ""} disabled={!viewers.length} onChange={event => {
              setViewer(event.target.value);
              setNodeId(null);
            }}>
              {!viewers.length && <option value="">Waiting for snapshots</option>}
              {viewers.map(item => <option key={item.alias} value={item.alias}>
                {item.snapshot?.client.display_name}{item.status !== "Live" && " (stale)"}
              </option>)}
            </select></label>
          </div>
          {snapshot && peer ? <>
            {peer.status !== "Live" && <p role="status">Stale snapshot · {peer.status}</p>}
            <p>Epoch {snapshot.epoch} · Labels show each sender’s next generation.</p>
            <RatchetTree snapshot={snapshot} names={names} changed={peer.changed} selected={selected?.id ?? null}
              senderLeaf={message?.epoch === snapshot.epoch ? message.sender_leaf : null} onSelect={setNodeId}/>
            <p className="visual-legend"><span>Mint border · Changed public node</span><span>Violet outline · Sending leaf</span></p>
          </> : <p className="visual-empty">Waiting for a group snapshot.</p>}
          {peers.length > 0 && <table className="visual-progress"><caption>Client progress</caption>
            <thead><tr><th>Client</th><th>Applied epoch</th><th>Connection and snapshot</th></tr></thead>
            <tbody>{peers.map(item => <tr key={item.alias}>
              <th scope="row">{item.snapshot?.client.display_name ?? item.displayName}</th>
              <td>{item.epoch ?? "—"}</td><td><span className={item.status === "Live" ? "visual-live" : ""}>{item.status}</span></td>
            </tr>)}</tbody>
          </table>}
        </section>
        <EpochDerivationPanel peer={peer} names={names}/>
      </div>
      <aside className="visual-aside">
        <section className="visual-panel"><h2>Node details</h2>
          {snapshot && selected ? <NodeDetails node={selected} snapshot={snapshot} names={names}/> : <p>Waiting for a tree snapshot.</p>}
        </section>
        <section className="visual-panel"><h2>Protocol events</h2>
          {events.length ? <ol className="visual-events">{events.map(event => <li key={event.key}>
            {event.title}<small>{event.detail}</small></li>)}</ol> : <p>Events appear here as clients apply them.</p>}
        </section>
      </aside>
    </div>
    <section className="visual-panel visual-traces" aria-label="Message derivation">
      <div className="visual-panel-heading"><h2>Message key derivation</h2>
        {messages.length > 0 && <label>Message <select value={messageKey && pair?.key === messageKey ? messageKey : ""}
          onChange={event => setMessageKey(event.target.value)}>
          <option value="">Latest message</option>
          {messages.map(item => {
            const event = item.frame;
            return <option key={item.key} value={item.key}>
              {event.transcript_index == null ? event.message_id : `#${event.transcript_index}`} · Epoch {event.epoch}
            </option>;
          })}
        </select></label>}
      </div>
      {pair && message ? <>
        <p className="visual-message-meta">Message {message.transcript_index == null ? "index unavailable" : "#" + message.transcript_index}
          {" · "}Epoch {message.epoch} · Generation {message.generation ?? unavailable}</p>
        <p className="visual-message-id">{message.message_id}</p>
        <MessageCards message={pair} peers={peers} names={names}/>
      </> : <p>Send a message in the group to see its trace.</p>}
    </section>
  </>;
}

export function Visual() {
  const [group, setGroup] = useState("");
  const [session, setSession] = useState("");
  const [error, setError] = useState("");
  const {clients, failed} = useClientDirectory();

  function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const groupId = group.trim();
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(groupId)) {
      setError("Enter the group ID shown by Copy group ID in a chat client.");
      return;
    }
    setError("");
    setSession(groupId);
  }

  return <div className="visual-page">
    <main className="visual-main">
      <header className="visual-hero">
        <h1>Live protocol view</h1>
        <p>Follow each client’s ratchet tree, applied epochs, and message key derivation.</p>
      </header>
      <form className="visual-controls" onSubmit={connect}>
        <label>Group ID <input value={group} onChange={event => setGroup(event.target.value)} placeholder="Paste a shared group ID" autoComplete="off" spellCheck={false}/></label>
        <button type="submit">{session ? "Apply group" : "Connect"}</button>
      </form>
      {failed && <p className="visual-error" role="status">Client directory unavailable. Check that the Inspector backend is running. This page will retry automatically.</p>}
      {!failed && clients === null && <p role="status">Loading demo clients…</p>}
      {!failed && clients?.length === 0 && <p role="status">No demo clients are registered. Start the Compose demo clients with the protocol feed enabled and a shared registration key. This page will refresh automatically.</p>}
      {error && <p className="visual-error" role="alert">{error}</p>}
      {session ? <LiveSession key={session} group={session} available={clients}/> : <section className="visual-panel visual-empty">
        <h2>Choose a group</h2>
        <p>Use <strong>Copy group ID</strong> in chat, then paste it here to follow the group.</p>
      </section>}
    </main>
  </div>;
}
