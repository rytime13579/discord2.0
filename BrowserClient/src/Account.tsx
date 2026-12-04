import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { GroupChatPanel } from "./GroupChatPanel";
import {
  authenticate, BrowserAuthError, enrollBrowser, getSession, listDevices, renewSession, revokeDevice, signOut,
} from "./chat/browserAuth";
import type { BrowserDevice, BrowserSession } from "./chat/browserAuth";

export function Account() {
  const [session, setSession] = useState<BrowserSession | null>(null);
  const [devices, setDevices] = useState<BrowserDevice[]>([]);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const clearSession = useCallback(() => {
    setSession(null);
    setDevices([]);
    setMode("signin");
  }, []);

  function handleError(problem: unknown) {
    if (problem instanceof BrowserAuthError && problem.status === 401) {
      clearSession();
    }
    setError(problem instanceof Error ? problem.message : "The account request failed.");
  }

  async function enter(current: BrowserSession) {
    const bound = await enrollBrowser(current);
    setSession(bound);
    setDevices(await listDevices());
  }

  useEffect(() => {
    void getSession().then(enter).catch((problem: unknown) => {
      if (!(problem instanceof BrowserAuthError && problem.status === 401)) handleError(problem);
    }).finally(() => setBusy(false));
  }, []);

  async function perform(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (problem) {
      handleError(problem);
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    void perform(async () => {
      const current = await authenticate(mode, String(fields.get("username")).trim().toLowerCase(), String(fields.get("password")));
      form.reset();
      await enter(current);
    });
  }

  function leave() {
    return perform(async () => {
      await signOut();
      clearSession();
    });
  }

  return (
    <section aria-label="Account">
      {error && <p role="alert">{error}</p>}
      {session ? (
        <>
          <h2>{session.username}</h2>
          <p>Current device <code>{session.device_id}</code></p>
          <div className="actions">
            <button disabled={busy} onClick={() => void perform(async () => setSession(await renewSession()))}>Renew session</button>
            <button disabled={busy} onClick={() => void leave()}>Sign out</button>
          </div>
          <h3>Devices</h3>
          <ul>
            {devices.map((device) => (
              <li key={device.device_id}>
                <code>{device.device_id}</code>{" "}
                {device.revoked ? "Revoked" : (
                  <button disabled={busy} onClick={() => void perform(async () => {
                    await revokeDevice(device.device_id);
                    if (device.device_id === session.device_id) {
                      clearSession();
                    } else {
                      setDevices(await listDevices());
                    }
                  })}>Revoke</button>
                )}
              </li>
            ))}
          </ul>
          <GroupChatPanel key={session.device_id} session={session} sessionEnded={clearSession} />
        </>
      ) : (
        <form onSubmit={submit}>
          <label>Username <input name="username" autoComplete="username" required minLength={3} maxLength={32} /></label>
          <label>Password <input name="password" type="password" autoComplete={mode === "signup" ? "new-password" : "current-password"} required minLength={8} maxLength={128} /></label>
          <div className="actions">
            <button disabled={busy} type="submit">{mode === "signup" ? "Register" : "Sign in"}</button>
            <button disabled={busy} type="button" onClick={() => setMode(mode === "signup" ? "signin" : "signup")}>
              {mode === "signup" ? "Use an existing account" : "Create account"}
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
