import subprocess
import sys
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from secrets import token_urlsafe
from typing import cast
from unittest.mock import MagicMock

import pytest

from Client import client_runner
from Client.inspection.protocol_events import ProtocolFeed
from Client.inspection.protocol_registration import ProtocolRegistration
from Client.inspection.protocol_ws import ProtocolWsSettings, SnapshotReader


def test_module_help_loads_the_client_packages() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "Client.client_runner", "--help"],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "--mode {prototype,real}" in result.stdout
    assert "--server-url" in result.stdout
    assert "--websocket-url" in result.stdout


def real_args(tmp_path: Path) -> list[str]:
    return [
        "--mode", "real", "--server-url", "http://api:8000",
        "--websocket-url", "ws://alice:8765", "--data-dir", str(tmp_path),
        "--display-name", "Alice",
    ]


@pytest.mark.parametrize("switch", [None, " FaLsE ", " TRUE "])
def test_real_client_demo_wiring(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, switch: str | None,
) -> None:
    key = token_urlsafe()
    monkeypatch.setenv("DEMO_KEY", key)
    monkeypatch.setenv("DEMO_PROTOCOL_CLIENT_ALIAS", "alice")
    monkeypatch.setenv("DEMO_PROTOCOL_REGISTRATION_URL", "http://inspector/internal/protocol/register")
    demo = switch == " TRUE "
    for name in ("DEMO_CAPTURE_ENABLED", "DEMO_PROTOCOL_WS_ENABLED", "DEMO_MESSAGE_KEYS_ENABLED"):
        monkeypatch.setenv(name, "false" if demo else "true")
    monkeypatch.setenv("DEMO_PROTOCOL_REGISTRATION_KEY", "ignored-legacy-key")
    monkeypatch.setenv("DEMO_PROTOCOL_WS_BIND_PORT", "9876" if demo else "unused")
    if switch is None:
        monkeypatch.delenv("ENABLE_DEMO", raising=False)
    else:
        monkeypatch.setenv("ENABLE_DEMO", switch)

    peer_listener = MagicMock()
    protocol_listener = MagicMock()
    frontend = MagicMock()
    worker_instance = MagicMock()
    worker = MagicMock(return_value=worker_instance)
    open_backend = MagicMock()
    root = MagicMock()
    monkeypatch.setattr(tk, "Tk", MagicMock(return_value=root))
    monkeypatch.setattr(client_runner, "listen", peer_listener)
    monkeypatch.setattr(client_runner, "listen_protocol", protocol_listener)
    monkeypatch.setattr(client_runner, "SignupFrontend", frontend)
    monkeypatch.setattr(client_runner, "SignupWorker", worker)
    monkeypatch.setattr(client_runner, "_open_backend", open_backend)

    client_runner.main(real_args(tmp_path))
    peer_listener.assert_called_once()
    frontend.assert_called_once_with(root, worker_instance, demo=demo)
    assert worker.call_args is not None and protocol_listener.call_args is not None
    _ = cast(Callable[[], object], worker.call_args.args[0])()
    settings, _, feed, registration = cast(
        tuple[ProtocolWsSettings | None, SnapshotReader, ProtocolFeed | None, ProtocolRegistration | None],
        protocol_listener.call_args.args,
    )
    open_backend.assert_called_once_with("http://api:8000", "ws://alice:8765", tmp_path, demo, feed)
    assert worker.call_args.kwargs["protocol_feed"] is feed
    if demo:
        assert settings == ProtocolWsSettings(port=9876)
        assert isinstance(feed, ProtocolFeed) and feed.capture_ratchet_steps
        assert registration == ProtocolRegistration(
            "http://inspector/internal/protocol/register", "alice", "Alice", key,
        )
    else:
        assert settings is feed is registration is None


@pytest.mark.parametrize("key", [None, " \t "])
def test_real_client_rejects_blank_demo_key_before_opening_window(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], key: str | None,
) -> None:
    root = MagicMock()
    monkeypatch.setattr(tk, "Tk", root)
    monkeypatch.setenv("ENABLE_DEMO", "TRUE")
    if key is None:
        monkeypatch.delenv("DEMO_KEY", raising=False)
    else:
        monkeypatch.setenv("DEMO_KEY", key)
    with pytest.raises(SystemExit) as error:
        client_runner.main(real_args(tmp_path))
    assert error.value.code == 2
    assert "DEMO_KEY must be nonblank when ENABLE_DEMO is true." in capsys.readouterr().err
    root.assert_not_called()
