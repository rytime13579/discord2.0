import React, { useLayoutEffect, useRef, useState } from "react";
import { Visual } from "./Visual";

type Capture = { group_id: string; group_name: string; user_id: string; display_name: string;
  applied_epoch: number; last_transcript_index: number };
type Row = { transcript_index: number; epoch: number | null; relation: string; result: string;
  plaintext: string | null; ciphertext: string | null };
type Report = { capture: Capture; rows: Row[] };
type KeyResult = { result: string; plaintext: string | null };

const captureSkeleton = JSON.stringify({
  format_version: "1",
  metadata: {
    user_id: "<user ID>",
    display_name: "<display name>",
    group_id: "<group ID>",
    group_name: "<group name>",
    applied_epoch: 2,
    captured_at: "2026-01-01T12:00:00Z",
    last_transcript_index: 7,
  },
  epoch_transcript_hash: "<32-byte Base64 transcript hash>",
  sender_data_secret: "<32-byte Base64 sender data secret>",
  leaves: [{
    public_signing_key: "<32-byte Base64 public signing key>",
    chain_secret: "<32-byte Base64 chain secret>",
    next_generation: 3,
  }, null],
}, null, 2);

function formatCapture(text: string): string | null {
  try {
    const capture: unknown = JSON.parse(text);
    if (capture === null || typeof capture !== "object" || Array.isArray(capture)) return null;
  } catch {
    return null;
  }

  // Format the original tokens so numeric values and escaped strings are preserved.
  let depth = 0;
  const newline = () => "\n" + "  ".repeat(depth);
  return text.replace(/"(?:[^"\\]|\\.)*"|\{\s*\}|\[\s*\]|[{}\[\],:]|\s+/g, token => {
    switch (token) {
      case "{":
      case "[":
        depth++;
        return token + newline();
      case "}":
      case "]":
        depth--;
        return newline() + token;
      case ",": return token + newline();
      case ":": return ": ";
      default: return token.startsWith('"') ? token : token.replace(/\s/g, "");
    }
  });
}

export function App() {
  const live = /^\/visual\/?$/.test(window.location.pathname);
  const navigation = <nav className="inspector-nav" aria-label="Inspector">
      <strong>6200 Foward-Secure Group Messaging</strong>
      <div><a href="/" aria-current={live ? undefined : "page"}>Transcript inspector</a>
        <a href="/visual" aria-current={live ? "page" : undefined}>Live protocol view</a></div>
    </nav>;
  return live ? <>{navigation}<Visual/></>
    : <div className="transcript-app">{navigation}<TranscriptInspector/></div>;
}

function TranscriptInspector() {
  const [json, setJson] = useState("");
  const captureInput = useRef<HTMLTextAreaElement>(null);
  const [inspection, setInspection] = useState<{report: Report; captureJson: string} | null>(null);
  const report = inspection?.report;
  const [focus, setFocus] = useState<number | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useLayoutEffect(() => {
    const input = captureInput.current;
    if (!input) return;
    const fit = () => {
      // Measure from the rows-based height so deleting text can shrink the field.
      input.style.height = "";
      input.style.height = `${input.scrollHeight + input.offsetHeight - input.clientHeight}px`;
    };
    fit();
    window.addEventListener("resize", fit);
    return () => window.removeEventListener("resize", fit);
  }, [json]);

  function pasteCapture(event: React.ClipboardEvent<HTMLTextAreaElement>) {
    const {value, selectionStart, selectionEnd} = event.currentTarget;
    if (value.slice(0, selectionStart).trim() || value.slice(selectionEnd).trim()) return;
    const formatted = formatCapture(event.clipboardData.getData("text/plain"));
    if (formatted === null) return;
    event.preventDefault();
    setJson(formatted);
  }

  async function inspect() {
    setBusy(true);
    setInspection(null);
    setFocus(null);
    setError("");
    try {
      const response = await fetch("/inspector/attempt", {method: "POST", cache: "no-store",
        headers: {"Content-Type": "application/json"}, body: json});
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Check the capture and try again.");
      setInspection({report: data, captureJson: json});
    } catch (err) {
      setError(err instanceof TypeError || err instanceof SyntaxError
        ? "Could not read the inspector response. Check that the inspector is running."
        : err instanceof Error ? err.message : "Inspection failed.");
    } finally { setBusy(false); }
  }

  return <main><header><h1>Malory's Message Decryption Tool</h1></header>
    <section><label>Demo capture JSON<textarea ref={captureInput} rows={5} autoComplete="off" spellCheck={false}
      value={json} disabled={busy} onChange={e => setJson(e.target.value)} onPaste={pasteCapture}/></label>
      <figure className="capture-skeleton">
        <figcaption id="capture-skeleton-title">Capture JSON skeleton</figcaption>
        <p>Read-only example. Binary fields contain 32 bytes encoded in standard Base64. A vacant leaf is <code>null</code>.</p>
        <pre tabIndex={0} aria-labelledby="capture-skeleton-title"><code>{captureSkeleton}</code></pre>
      </figure>
      <button disabled={busy || !json.trim()} onClick={inspect}>Inspect Encrypted Messages</button></section>
    {busy && <p role="status">Inspecting transcript…</p>}
    {error && <p role="alert">{error}</p>}
    {inspection && report && <section><h2>{report.capture.group_name}</h2>
      <p>Group {report.capture.group_id} · Captured by {report.capture.display_name} ({report.capture.user_id})
        {" · "}Epoch {report.capture.applied_epoch} · T at #{report.capture.last_transcript_index}</p>
      {report.rows.length === 0 ? <p>No messages have been archived in this group.</p> :
        <div className="scroll"><table><thead><tr>
          {["Index", "Epoch", "Boundary", "Result", "Message"].map(label => <th key={label}>{label}</th>)}
        </tr></thead><tbody>{report.rows.map(row => <TranscriptRow key={row.transcript_index}
          row={row} focused={focus === row.transcript_index} captureJson={inspection.captureJson}
          onFocus={() => setFocus(row.transcript_index)}/>)}</tbody></table></div>}</section>}
  </main>;
}

function TranscriptRow({row, focused, captureJson, onFocus}: {
  row: Row; focused: boolean; captureJson: string; onFocus: () => void;
}) {
  const [key, setKey] = useState("");
  const [attempt, setAttempt] = useState<KeyResult | null>(null);
  const [busy, setBusy] = useState(false);

  async function tryKey(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setAttempt(null);
    setKey("");
    try {
      const response = await fetch("/inspector/attempt-key", {method: "POST", cache: "no-store",
        headers: {"Content-Type": "application/json"}, body: JSON.stringify({
          capture: JSON.parse(captureJson), transcript_index: row.transcript_index, message_key: key,
        })});
      const data = await response.json();
      setAttempt(response.ok ? data : {result: data.detail || "Could not check the message key.", plaintext: null});
    } catch {
      setAttempt({result: "Could not check the message key.", plaintext: null});
    } finally { setBusy(false); }
  }

  const result = attempt?.result ?? row.result;
  const plaintext = attempt ? attempt.plaintext : row.plaintext;
  return <tr className={focused ? "focused" : ""} onClick={onFocus}>
    <td><button aria-pressed={focused}>#{row.transcript_index}</button></td>
    <td>{row.epoch ?? "Unknown"}</td><td>{row.relation}</td>
    <td aria-live="polite" className={result === "Decrypted" && !busy ? "success" : undefined}>
      {busy ? "Checking message key…" : result}</td>
    <td><strong>{result === "Decrypted" ? "Verified plaintext" : "Original ciphertext"}</strong>
      <div className="message">{plaintext ?? row.ciphertext ?? "Unavailable in archive"}</div>
      {typeof row.ciphertext === "string" && <form className="message-key-form" onSubmit={tryKey}>
        <label>Message key<input type="password" autoComplete="off" spellCheck={false}
          value={key} disabled={busy} onChange={event => setKey(event.target.value)}/></label>
        <button disabled={busy || !key}>Try key</button>
      </form>}
    </td>
  </tr>;
}
