import {useEffect, useState} from "react";

export type DemoClient = {alias: string; display_name: string; websocket_path: string};

function isDemoClient(value: unknown): value is DemoClient {
  if (!value || typeof value !== "object") return false;
  const client = value as Partial<DemoClient>;
  return typeof client.alias === "string" && /^[a-z0-9_-]{1,64}$/.test(client.alias)
    && typeof client.display_name === "string"
    && client.websocket_path === `/inspector/protocol/feed/${client.alias}`;
}

export function feedUrl(client: DemoClient): string {
  const url = new URL(client.websocket_path, window.location.origin);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.href;
}

export function useClientDirectory() {
  const [clients, setClients] = useState<DemoClient[] | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const stop = new AbortController();
    let timer: number | undefined;

    async function refresh() {
      try {
        const response = await fetch("/inspector/protocol/clients", {
          signal: AbortSignal.any([stop.signal, AbortSignal.timeout(4000)]),
        });
        if (!response.ok) throw new Error("Directory request failed.");
        const entries: unknown = await response.json();
        if (!Array.isArray(entries) || !entries.every(isDemoClient)) throw new Error("Invalid directory.");
        if (!stop.signal.aborted) {
          setClients(entries);
          setFailed(false);
        }
      } catch {
        if (!stop.signal.aborted) setFailed(true);
      } finally {
        if (!stop.signal.aborted) timer = window.setTimeout(refresh, 5000);
      }
    }

    void refresh();
    return () => {
      stop.abort();
      window.clearTimeout(timer);
    };
  }, []);

  return {clients, failed};
}
