import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { approvePairing, beginPairing, verifyPairingCode } from "./chat/historyPairing";

export function HistoryRestore({ account, unlocked, restore, recoverySecret }: {
  account: string;
  unlocked: boolean;
  restore: (secret: string) => Promise<void>;
  recoverySecret: () => Promise<string>;
}) {
  const [code, setCode] = useState("");
  const [secret, setSecret] = useState("");
  const [verified, setVerified] = useState<Awaited<ReturnType<typeof verifyPairingCode>>>();
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => request.current?.abort(), []);

  function cancel() {
    request.current?.abort();
    request.current = undefined;
    setCode("");
    setStatus("");
  }

  async function run(action: () => Promise<void>) {
    setError("");
    setBusy(true);
    try {
      await action();
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Could not restore personal history.");
    } finally {
      setBusy(false);
    }
  }

  function enterRecovery(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const recovery = String(new FormData(form).get("recovery-secret")).trim();
    form.reset();
    return run(() => restore(recovery));
  }

  function pair() {
    cancel();
    return run(async () => {
      const controller = new AbortController();
      request.current = controller;
      const pairingCode = await beginPairing(account, controller.signal, async (received) => {
        setCode("");
        setStatus("");
        setBusy(true);
        try {
          await restore(received);
        } finally {
          setBusy(false);
        }
      }, (reason) => {
        setCode("");
        setStatus("");
        setError(reason);
      });
      if (!controller.signal.aborted) {
        setCode(pairingCode);
        setStatus("Waiting for approval");
      }
    });
  }

  function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const entered = String(new FormData(form).get("pairing-code")).trim();
    return run(async () => {
      setVerified(undefined);
      setVerified(await verifyPairingCode(account, entered));
      setStatus("Pairing code verified. Compare the full code with the new browser before approving.");
    });
  }

  return (
    <section aria-label="History recovery">
      {error && <p role="alert">{error}</p>}
      {status && <p>{status}</p>}
      {unlocked ? (
        <>
          <button type="button" disabled={busy} onClick={() => void run(async () => setSecret(await recoverySecret()))}>
            Show recovery secret
          </button>
          {secret && <label>Saved recovery secret <input value={secret} readOnly autoComplete="off" /></label>}
          <form onSubmit={(event) => void verify(event)}>
            <label>Pairing code from new browser <input name="pairing-code" required autoComplete="off"
              onChange={() => { setVerified(undefined); setStatus(""); }} /></label>
            <button disabled={busy}>Verify pairing code</button>
          </form>
          {verified && <button type="button" disabled={busy} onClick={() => void run(async () => {
            await approvePairing(account, verified, await recoverySecret());
            setVerified(undefined);
            setStatus("History pairing approved");
          })}>Approve history pairing</button>}
        </>
      ) : (
        <>
          <form onSubmit={(event) => void enterRecovery(event)}>
            <label>Recovery secret <input name="recovery-secret" type="password" required autoComplete="off" /></label>
            <button disabled={busy}>Restore with recovery secret</button>
          </form>
          <button type="button" disabled={busy || Boolean(code)} onClick={() => void pair()}>Request history pairing</button>
          {code && <>
            <label>New browser pairing code <input value={code} readOnly /></label>
            <button type="button" onClick={cancel}>Cancel history pairing</button>
          </>}
        </>
      )}
    </section>
  );
}
