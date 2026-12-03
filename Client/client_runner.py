"""Launch the chat prototype or the real signup client."""

import tkinter as tk
from argparse import ArgumentParser, Namespace
from collections.abc import Generator, Sequence
from contextlib import closing, contextmanager
from os import environ
from pathlib import Path
from typing import Literal

from demo_config import get_demo_key

from .networking.api_client import ApiClient
from .networking.chat_live import SyncHints, listen, peer_address
from .backend.client_backend import ClientBackend
from .ui.client_frontend import ClientFrontend
from .identity.service import IdentityService
from .inspection.protocol_events import ProtocolFeed
from .inspection.protocol_registration import ProtocolRegistration
from .inspection.protocol_ws import ProtocolWsSettings, listen_protocol
from .backend.prototype_backend import PrototypeBackend
from .ui.signup_frontend import SignupFrontend, SignupWorker
from .storage.state_store import ClientStateStore


class _Arguments(Namespace):
    mode: Literal["prototype", "real"] = "prototype"
    server_url: str | None = None
    websocket_url: str | None = None
    data_dir: Path | None = None
    display_name: str | None = None
    websocket_bind_host: str = "127.0.0.1"
    websocket_bind_port: int | None = None


@contextmanager
def _open_backend(
    server_url: str, websocket_url: str, data_dir: Path,
    demo: bool = False,
    protocol_feed: ProtocolFeed | None = None,
) -> Generator[ClientBackend, None, None]:
    with closing(ClientStateStore(data_dir)) as store, closing(ApiClient(server_url)) as api:
        yield ClientBackend(store, IdentityService(), api, websocket_url, demo, protocol_feed)


def _run_real(
    root: tk.Tk, server_url: str, websocket_url: str, data_dir: Path,
    bind_host: str, bind_port: int, path: str, display_name: str | None,
    protocol_settings: ProtocolWsSettings | None,
    registration: ProtocolRegistration | None,
) -> None:
    hints = SyncHints()
    demo = protocol_settings is not None
    feed = ProtocolFeed(capture_ratchet_steps=True) if demo else None
    with listen(hints, bind_host, bind_port, path):
        worker = SignupWorker(
            lambda: _open_backend(server_url, websocket_url, data_dir, demo, feed),
            hints, display_name, protocol_feed=feed,
        )
        try:
            with listen_protocol(protocol_settings, worker.request_protocol_snapshot, feed, registration):
                _ = SignupFrontend(root, worker, demo=demo)
                root.mainloop()
        finally:
            worker.close()
            worker.join()


def main(argv: Sequence[str] | None = None) -> None:
    parser = ArgumentParser(description=__doc__)
    _ = parser.add_argument("--mode", choices=("prototype", "real"), default="prototype")
    _ = parser.add_argument("--server-url", help="HTTP(S) server origin without /api")
    _ = parser.add_argument("--websocket-url", help="Advertised WebSocket address for signup")
    _ = parser.add_argument("--display-name", help="Register this name on first launch in real mode")
    _ = parser.add_argument("--data-dir", type=Path, help="Directory for this client's SQLite database")
    _ = parser.add_argument("--websocket-bind-host", default="127.0.0.1", help="Listener bind host")
    _ = parser.add_argument("--websocket-bind-port", type=int, help="Listener port, defaults to the advertised port")
    args = parser.parse_args(argv, namespace=_Arguments())
    if args.mode == "prototype":
        root = tk.Tk()
        _ = ClientFrontend(root, PrototypeBackend(root.after))
        root.mainloop()
        return

    if not args.server_url or not args.websocket_url or args.data_dir is None:
        parser.error("--mode real requires --server-url, --websocket-url, and --data-dir")
    try:
        advertised_port, path = peer_address(args.websocket_url)
        key = get_demo_key(environ)
        protocol_settings = ProtocolWsSettings.from_env(environ) if key is not None else None
        registration = (
            ProtocolRegistration.from_env(environ, args.display_name, key) if key is not None else None
        )
    except ValueError as error:
        parser.error(str(error))
    bind_port = args.websocket_bind_port if args.websocket_bind_port is not None else advertised_port
    if not 1 <= bind_port <= 65535:
        parser.error("--websocket-bind-port must be between 1 and 65535")
    _run_real(tk.Tk(), args.server_url, args.websocket_url, args.data_dir,
              args.websocket_bind_host, bind_port, path, args.display_name, protocol_settings, registration)


if __name__ == "__main__":
    main()
