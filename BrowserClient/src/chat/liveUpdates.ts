import { BrowserAuthError, getSession } from "./browserAuth";

const initialDelay = 250;
const maxDelay = 5_000;
const idleTimeout = 40_000;

export function connectLiveUpdates(
  deviceId: string, sync: () => void, sessionEnded: () => void, refreshPresence: () => void,
): () => void {
  let stopped = false;
  let checking = false;
  let socket: WebSocket | undefined;
  let retryTimer: number | undefined;
  let idleTimer: number | undefined;
  let delay = initialDelay;

  function scheduleReconnect() {
    if (stopped || retryTimer !== undefined || !navigator.onLine) return;
    retryTimer = window.setTimeout(() => {
      retryTimer = undefined;
      void reconnect();
    }, delay);
    delay = Math.min(delay * 2, maxDelay);
  }

  async function reconnect() {
    if (stopped || checking || socket || !navigator.onLine) return;
    checking = true;
    try {
      const session = await getSession();
      if (stopped) return;
      if (session.device_id === deviceId) connect();
      else sessionEnded();
    } catch (error) {
      if (stopped) return;
      if (error instanceof BrowserAuthError && error.status === 401) sessionEnded();
      else scheduleReconnect();
    } finally {
      checking = false;
    }
  }

  function connect() {
    const url = new URL("/api/browser/live", window.location.origin);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    const connection = new WebSocket(url);
    socket = connection;
    function waitForServer() {
      window.clearTimeout(idleTimer);
      idleTimer = window.setTimeout(() => connection.close(), idleTimeout);
    }

    waitForServer();
    connection.onmessage = ({ data }: MessageEvent<unknown>) => {
      waitForServer();
      if (data === "sync") {
        delay = initialDelay;
        sync();
      } else if (data === "heartbeat") {
        refreshPresence();
      }
    };
    connection.onclose = () => {
      window.clearTimeout(idleTimer);
      socket = undefined;
      scheduleReconnect();
    };
  }

  function online() {
    if (socket?.readyState === WebSocket.OPEN) {
      sync();
    } else {
      window.clearTimeout(retryTimer);
      retryTimer = undefined;
      void reconnect();
    }
  }

  connect();
  window.addEventListener("online", online);
  return () => {
    stopped = true;
    window.clearTimeout(retryTimer);
    window.clearTimeout(idleTimer);
    window.removeEventListener("online", online);
    if (socket) {
      socket.onmessage = null;
      socket.onclose = null;
      socket.close();
    }
  };
}
