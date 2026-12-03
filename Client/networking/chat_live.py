"""WebSocket wakeups for the authenticated archive sync."""

from collections.abc import Generator, Iterable
from contextlib import contextmanager
from re import fullmatch
from socket import AF_INET, AF_INET6
from typing import cast
from threading import Lock, Thread
from urllib.parse import urlsplit

from websockets.exceptions import WebSocketException
from websockets.sync.client import connect
from websockets.sync.server import ServerConnection, serve

MAX_GROUP_ID = 128
MAX_FRAME = len("sync:") + MAX_GROUP_ID


def _group_id(value: str) -> bool:
    return fullmatch(r"[A-Za-z0-9_-]{1,128}", value) is not None


def peer_address(url: str) -> tuple[int, str]:
    address = urlsplit(url)
    if (address.scheme not in ("ws", "wss") or not address.hostname
            or address.username is not None or address.password is not None or address.fragment
            or address.port == 0):
        raise ValueError("Use a ws:// or wss:// peer URL without credentials or a fragment.")
    path = address.path or "/"
    if address.query:
        path += "?" + address.query
    return address.port or (443 if address.scheme == "wss" else 80), path


class SyncHints:
    """A bounded inbox of group IDs. The backend worker owns the active roster."""

    def __init__(self) -> None:
        self._lock: Lock = Lock()
        self._active: set[str] = set()
        self._pending: set[str] = set()

    def set_active(self, groups: Iterable[str]) -> None:
        with self._lock:
            self._active = set(groups)
            self._pending.intersection_update(self._active)

    def offer(self, frame: str | bytes) -> bool:
        if not isinstance(frame, str) or len(frame) > MAX_FRAME or not frame.startswith("sync:"):
            return False
        group_id = frame[5:]
        if not _group_id(group_id):
            return False
        with self._lock:
            if group_id not in self._active or group_id in self._pending:
                return False
            self._pending.add(group_id)
            return True

    def drain(self) -> set[str]:
        with self._lock:
            pending, self._pending = self._pending, set()
            return pending


@contextmanager
def listen(hints: SyncHints, host: str, port: int, path: str) -> Generator[int, None, None]:
    def receive(socket: ServerConnection) -> None:
        if socket.request is None or socket.request.path != path:
            return
        try:
            _ = hints.offer(socket.recv(timeout=1))
        except (WebSocketException, TimeoutError, OSError):
            pass

    with serve(receive, host, port, max_size=MAX_FRAME, open_timeout=1,
               close_timeout=1, compression=None) as server:
        thread = Thread(target=server.serve_forever, name="chat-notifications", daemon=True)
        thread.start()
        try:
            assert server.socket.family in (AF_INET, AF_INET6)
            endpoint = cast(tuple[str, int] | tuple[str, int, int, int], server.socket.getsockname())
            yield endpoint[1]
        finally:
            server.shutdown()
            thread.join()


def notify_peer(url: str, group_id: str) -> None:
    _ = peer_address(url)
    if not _group_id(group_id):
        raise ValueError("Invalid group identifier for peer notification.")
    with connect(url, open_timeout=1, close_timeout=1, proxy=None, compression=None) as socket:
        socket.send("sync:" + group_id)
