import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { BrowserAuthError, cancelLogin, decideLogin, enrollBrowser, exchangeLogin, getSession, listLoginRequests } from "./chat/browserAuth";
import type { BrowserSession, LoginRequest, PendingLogin } from "./chat/browserAuth";

export function PendingSignIn({ initial, onFinished, onCancel }: {
  initial: PendingLogin;
  onFinished: (session: BrowserSession) => void;
  onCancel: () => void;
}) {
  const [pending, setPending] = useState(initial);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const acting = useRef(false);

  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    async function refresh(): Promise<boolean> {
      try {
        if (acting.current) return true;
        const current = await getSession();
        if (!active || acting.current) return active;
        const next = current.pending_login;
        if (next && next.request_id !== initial.request_id) {
          setPending({ ...initial, state: "unavailable" });
          return false;
        }
        if (next) setPending(next);
        if (next && next.state !== "approved") {
          setError("");
          return next.state === "pending";
        }
        if (!next && !current.device_id) {
          setPending({ ...initial, state: "unavailable" });
          return false;
        }
        acting.current = true;
        setBusy(true);
        try {
          const bound = next ? await exchangeLogin(current, next) : await enrollBrowser(current);
          if (active) onFinished(bound);
          return false;
        } finally {
          acting.current = false;
          if (active) setBusy(false);
        }
      } catch (problem) {
        if (!active) return false;
        if (problem instanceof BrowserAuthError && [401, 410].includes(problem.status)) {
          setPending({ ...initial, state: "expired" });
          setError("");
          return false;
        } else {
          setError(problem instanceof Error ? problem.message : "Could not check sign-in.");
          return true;
        }
      }
    }
    function poll() {
      void refresh().then((again) => {
        if (active && again) timer = window.setTimeout(poll, 1_000);
      });
    }
    poll();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [initial, onFinished]);

  async function cancel() {
    if (acting.current) return;
    acting.current = true;
    setBusy(true);
    try {
      await cancelLogin(initial.request_id);
      onCancel();
    } catch (problem) {
      if (problem instanceof BrowserAuthError && [401, 404].includes(problem.status)) onCancel();
      else setError(problem instanceof Error ? problem.message : "Could not cancel sign-in.");
    } finally {
      acting.current = false;
      setBusy(false);
    }
  }

  const messages = {
    pending: "Enter this code on your root device to approve this browser.",
    approved: "Finishing sign-in…",
    denied: "Sign-in denied.",
    expired: "Sign-in request expired.",
    unavailable: "This sign-in request is unavailable.",
  };
  return (
    <main className="sign-in">
      <h1>{pending.state === "pending" ? "Check " + pending.root_label : "Browser sign-in"}</h1>
      <p role="status">{messages[pending.state]}</p>
      {pending.state === "pending" && <p>Sign-in code <strong>{pending.code}</strong></p>}
      {error && <p role="alert">{error}</p>}
      <button type="button" disabled={busy} onClick={() => void cancel()}>
        {pending.state === "pending" || pending.state === "approved" ? "Cancel sign-in" : "Back to sign-in"}
      </button>
    </main>
  );
}

export function BrowserSignInRequests({ deviceId, update }: { deviceId: string; update: number }) {
  const [items, setItems] = useState<LoginRequest[]>([]);
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    void listLoginRequests(controller.signal).then((requests) => {
      if (!controller.signal.aborted) setItems(requests);
    }, () => {});
    return () => controller.abort();
  }, [deviceId, update, refresh]);

  async function decide(id: string, decision: "approve" | "deny", code?: string) {
    setBusy(id);
    setError("");
    try {
      await decideLogin(deviceId, id, decision, code);
      setItems((current) => current.filter((item) => item.request_id !== id));
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Could not decide sign-in.");
    } finally {
      setBusy(undefined);
      setRefresh((value) => value + 1);
    }
  }

  function approve(event: FormEvent<HTMLFormElement>, id: string) {
    event.preventDefault();
    const code = String(new FormData(event.currentTarget).get("code"));
    void decide(id, "approve", code);
  }

  if (items.length === 0 && !error) return null;
  return (
    <section className="people-panel" aria-label="Browser sign-in requests">
      {error && <p role="alert">{error}</p>}
      {items.map((item) => (
        <form className="people-search" key={item.request_id} onSubmit={(event) => approve(event, item.request_id)}>
          <h2>New browser sign-in</h2>
          <p>{item.browser_name ?? "Unknown browser"} on {item.os_name ?? "unknown OS"} ·{" "}
            <time dateTime={item.created_at}>{new Date(item.created_at).toLocaleString()}</time></p>
          <p>Approval signs this browser in to your account and authorizes it to join your groups.
            Encrypted history still requires its history passphrase or a transfer from a trusted browser.</p>
          <label>Sign-in code <input name="code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} required autoComplete="off" /></label>
          <div className="actions">
            <button disabled={busy !== undefined}>Approve sign-in</button>
            <button type="button" disabled={busy !== undefined} onClick={() => void decide(item.request_id, "deny")}>Deny sign-in</button>
          </div>
        </form>
      ))}
    </section>
  );
}
