import {useEffect, useRef, useState} from "react";
import {type DerivationHistory, recordDerivationMessage, recordDerivationSnapshot} from "./derivationHistory";
import {type Identity, type Message, type Snapshot, parseFrame} from "./protocol";
import {feedUrl, type DemoClient} from "./useClientDirectory";

export type Peer = {
  alias: string; displayName: string; status: string; registered: boolean;
  epoch: number | null; snapshot: Snapshot | null; changed: number[]; derivations: DerivationHistory;
};
export type ObservedMessage = {client: Identity; frame: Message};
type Roster = ReadonlyMap<number, string>;
export type MessageTrace = {
  key: string; frame: Message; sent?: ObservedMessage;
  receipts: ReadonlyMap<string, ObservedMessage>; roster?: Roster;
};
type EventRow = {key: string; title: string; detail: string};
type View = {peers: Peer[]; messages: MessageTrace[]; events: EventRow[]};
type Connection = {
  peer: Peer; url: string; socket?: WebSocket; retry?: number; deadline?: number;
  delay: number; probe?: () => void;
};

const historyLimit = 48;
const initialDelay = 400;
const emptyView: View = {peers: [], messages: [], events: []};

function readRoster(snapshot: Snapshot) {
  const roster = new Map<number, string>();
  for (const node of snapshot.nodes) {
    if (node.leaf_index !== null && node.occupied && node.member_id !== null) {
      roster.set(node.leaf_index, node.member_id);
    }
  }
  return roster.size ? roster : undefined;
}

function observeGroup(group: string, publish: (view: View) => void) {
  const connections = new Map<string, Connection>();
  const rosters = new Map<number, Roster>();
  let messages: MessageTrace[] = [];
  let events: EventRow[] = [];
  let newestEpoch = -1;
  let epochRevision = 0;

  function publishView() {
    publish({peers: [...connections.values()].map(connection => connection.peer), messages, events});
  }

  function update(connection: Connection, change: Partial<Peer>) {
    connection.peer = {...connection.peer, ...change};
  }

  function disconnect(connection: Connection) {
    const socket = connection.socket;
    connection.socket = undefined;
    connection.probe = undefined;
    window.clearTimeout(connection.retry);
    window.clearTimeout(connection.deadline);
    socket?.close();
  }

  function recordEpoch(epoch: number, snapshot: Snapshot | null) {
    const advanced = epoch > newestEpoch;
    newestEpoch = Math.max(newestEpoch, epoch);
    const roster = snapshot && !rosters.has(epoch) ? readRoster(snapshot) : undefined;
    if (roster) {
      rosters.set(epoch, roster);
      // Tracked messages retain their own roster even after this cache rolls over.
      messages = messages.map(message => message.frame.epoch === epoch && !message.roster
        ? {...message, roster} : message);
      if (rosters.size > historyLimit) rosters.delete(rosters.keys().next().value!);
    }
    if (advanced || roster) {
      epochRevision++;
      // A probe has no client identity until its first successful snapshot.
      for (const connection of connections.values()) connection.probe?.();
    }
  }

  function rosterAt(epoch: number) {
    const cached = rosters.get(epoch);
    if (cached) return cached;
    for (const {peer} of connections.values()) {
      if (peer.snapshot?.epoch === epoch) {
        const roster = readRoster(peer.snapshot);
        if (roster) return roster;
      }
    }
  }

  function addEvent(connection: Connection, frame: {stream_id: string; sequence: number},
    title: string, detail: string) {
    const key = JSON.stringify([connection.peer.alias, frame.stream_id, frame.sequence]);
    events = [{key, title, detail}, ...events].slice(0, 30);
  }

  function recordMessage(connection: Connection, client: Identity, frame: Message) {
    const key = JSON.stringify([frame.group_id, frame.message_id]);
    const known = messages.find(message => message.key === key);
    const sent = frame.type === "message_sent";
    if (known && (known.frame.epoch !== frame.epoch || (sent ? known.sent : known.receipts.has(client.id)))) return;

    const snapshot = connection.peer.snapshot;
    const generation = frame.trace?.next_chain.generation ?? (frame.generation === null ? null : frame.generation + 1);
    if (connection.peer.status === "Live" && snapshot?.epoch === frame.epoch
        && generation !== null && frame.sender_leaf !== null) {
      update(connection, {snapshot: {...snapshot, nodes: snapshot.nodes.map(node =>
        node.leaf_index === frame.sender_leaf
          ? {...node, next_generation: Math.max(node.next_generation ?? 0, generation)}
          : node)}});
    }

    const observation = {client, frame};
    const message: MessageTrace = known ?? {key, frame, receipts: new Map(), roster: rosterAt(frame.epoch)};
    const updated = sent ? {...message, sent: observation, frame}
      : {...message, receipts: new Map(message.receipts).set(client.id, observation)};
    messages = known ? messages.map(item => item === known ? updated : item)
      : [updated, ...messages].slice(0, historyLimit);
    const index = frame.transcript_index === null ? frame.message_id : "#" + frame.transcript_index;
    addEvent(connection, frame, `${client.display_name} ${sent ? "sent" : "received"} message ${index}`,
      `Epoch ${frame.epoch} · Generation ${frame.generation ?? "unavailable"}`);
  }

  function schedule(connection: Connection, retry: () => void) {
    connection.retry = window.setTimeout(retry, connection.delay);
    connection.delay = Math.min(connection.delay * 2, 5000);
  }

  function connect(connection: Connection) {
    update(connection, {status: "Connecting"});
    let socket: WebSocket;
    try {
      socket = new WebSocket(connection.url);
    } catch {
      update(connection, {status: "Unable to open WebSocket · Reconnecting"});
      schedule(connection, () => connect(connection));
      publishView();
      return;
    }
    connection.socket = socket;
    let stream: string | null = null;
    let sequence = 0;
    let identity: Identity | null = null;
    let epoch: number | null = null;
    let subscribedAt = epochRevision;
    const current = () => connection.socket === socket;

    function reset(reason: string, reconnect = true) {
      if (!current()) return;
      disconnect(connection);
      update(connection, {status: reason});
      if (reconnect) schedule(connection, () => connect(connection));
      publishView();
    }

    function awaitSnapshot() {
      connection.deadline = window.setTimeout(() => reset("Snapshot timed out · Reconnecting"), 8000);
    }

    function subscribe() {
      if (!current()) return;
      window.clearTimeout(connection.retry);
      connection.probe = undefined;
      subscribedAt = epochRevision;
      socket.send(JSON.stringify({version: 1, type: "subscribe", group_id: group}));
    }

    awaitSnapshot();
    socket.addEventListener("open", () => {
      if (!current()) return;
      update(connection, {status: "Waiting for snapshot"});
      subscribe();
      publishView();
    });
    socket.addEventListener("close", () => reset("Disconnected · Reconnecting"));
    socket.addEventListener("error", () => reset("Connection failed · Reconnecting"));
    socket.addEventListener("message", event => {
      if (!current()) return;
      const frame = parseFrame(event.data);
      if (frame?.stream_id === stream && frame.sequence <= sequence) return;
      if (!frame || frame.sequence !== sequence + 1 || (stream !== null && stream !== frame.stream_id)) {
        reset("Stream interrupted · Reconnecting");
        return;
      }
      stream = frame.stream_id;
      sequence = frame.sequence;
      if (frame.type === "error") {
        if (frame.code === "unknown_group" && !identity) {
          window.clearTimeout(connection.deadline);
          update(connection, {status: "Group state unavailable"});
          function probe() {
            subscribe();
            awaitSnapshot();
          }
          if (subscribedAt !== epochRevision) {
            probe();
          } else {
            connection.probe = probe;
            schedule(connection, probe);
          }
          publishView();
        } else {
          const recoverable = frame.code === "event_gap" || frame.code === "snapshot_unavailable";
          reset(recoverable ? `${frame.message} Reconnecting…` : frame.message, recoverable);
        }
        return;
      }
      if (frame.type === "snapshot") {
        if (identity || frame.snapshot.group.id !== group) {
          reset("Unexpected snapshot · Reconnecting");
          return;
        }
        identity = frame.snapshot.client;
        epoch = frame.snapshot.epoch;
        window.clearTimeout(connection.deadline);
        connection.delay = initialDelay;
        const previous = connection.peer.snapshot?.client.id === identity.id ? connection.peer.derivations : new Map();
        let derivations = recordDerivationSnapshot(previous, frame.snapshot);
        for (const message of frame.recent_messages ?? []) {
          if (message.client_id === identity.id && message.group_id === group && message.epoch === epoch) {
            derivations = recordDerivationMessage(derivations, message);
          }
        }
        update(connection, {epoch, snapshot: frame.snapshot, changed: [], status: "Live", derivations});
        recordEpoch(epoch, frame.snapshot);
      } else {
        if (!identity || frame.group_id !== group) {
          reset("Snapshot required · Reconnecting");
          return;
        }
        if (frame.client_id !== undefined && frame.client_id !== identity.id) return;
        if (frame.type === "epoch_applied") {
          if (epoch !== null && frame.epoch <= epoch) return;
          if (frame.previous_epoch !== epoch || (frame.snapshot && (frame.snapshot.group.id !== group
              || frame.snapshot.client.id !== identity.id || frame.snapshot.epoch !== frame.epoch))) {
            reset("Unexpected epoch update · Reconnecting");
            return;
          }
          epoch = frame.epoch;
          update(connection, {epoch: frame.epoch, snapshot: frame.snapshot ?? connection.peer.snapshot,
            changed: frame.changed_public_node_ids ?? [], status: frame.snapshot ? "Live" : "Removed from group",
            derivations: frame.snapshot ? recordDerivationSnapshot(connection.peer.derivations, frame.snapshot)
              : connection.peer.derivations});
          recordEpoch(frame.epoch, frame.snapshot);
          addEvent(connection, frame, `${identity.display_name} applied epoch ${frame.epoch}`,
            frame.snapshot ? `Previous epoch ${frame.previous_epoch ?? "unavailable"}` : "Local tree unavailable");
        } else {
          if (frame.client_id === identity.id && epoch !== null && frame.epoch <= epoch) {
            update(connection, {derivations: recordDerivationMessage(connection.peer.derivations, frame)});
          }
          recordMessage(connection, identity, frame);
        }
      }
      publishView();
    });
    publishView();
  }

  return {
    reconcile(clients: DemoClient[]) {
      const active = new Map(clients.map(client => [client.alias, client]));
      for (const [alias, connection] of connections) {
        if (active.has(alias) || !connection.peer.registered) continue;
        disconnect(connection);
        if (connection.peer.snapshot) update(connection, {registered: false, status: "Offline in directory"});
        else connections.delete(alias);
      }
      for (const [alias, client] of active) {
        const url = feedUrl(client);
        const connection = connections.get(alias);
        if (!connection) {
          const peer = {alias, displayName: client.display_name, registered: true, status: "Connecting",
            epoch: null, snapshot: null, changed: [], derivations: new Map()};
          const newConnection = {peer, url, delay: initialDelay};
          connections.set(alias, newConnection);
          connect(newConnection);
        } else {
          const reconnect = !connection.peer.registered || url !== connection.url;
          update(connection, {registered: true, displayName: client.display_name});
          if (reconnect) {
            disconnect(connection);
            connection.url = url;
            connection.delay = initialDelay;
            connect(connection);
          }
        }
      }
      publishView();
    },
    stop() {
      for (const connection of connections.values()) disconnect(connection);
    },
  };
}

// The group keys the live session. Directory refreshes only reconcile its aliases.
export function useProtocolFeed(group: string, clients: DemoClient[] | null): View {
  const [view, setView] = useState(emptyView);
  const session = useRef<ReturnType<typeof observeGroup> | null>(null);
  useEffect(() => {
    const feed = observeGroup(group, setView);
    session.current = feed;
    return () => {
      feed.stop();
      session.current = null;
    };
  }, [group]);
  useEffect(() => {
    if (clients) session.current?.reconcile(clients);
  }, [group, clients]);
  return view;
}
