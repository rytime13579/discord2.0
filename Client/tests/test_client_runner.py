import os
import subprocess
import sys
import tkinter as tk
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import cast
from unittest.mock import MagicMock

import pytest

from Client import client_runner
from Client.networking.chat_live import SyncHints, listen
from Client.ui.signup_frontend import SignupResult, SignupWorker


def test_module_help_loads_the_client_packages() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "Client.client_runner", "--help"],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "--data-dir" in result.stdout
    assert "--server-url" in result.stdout
    assert "--websocket-url" in result.stdout


def real_args(tmp_path: Path) -> list[str]:
    return [
        "--server-url", "http://api:8000",
        "--websocket-url", "ws://alice:8765", "--data-dir", str(tmp_path),
        "--display-name", "Alice",
    ]


def test_client_starts_real_backend_and_peer_listener(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    peer_listener = MagicMock()
    frontend = MagicMock()
    close_worker = MagicMock()
    join_worker = MagicMock()
    worker_instance = MagicMock(close=close_worker, join=join_worker)
    worker = MagicMock(return_value=worker_instance)
    open_backend = MagicMock()
    mainloop = MagicMock()
    root = MagicMock(mainloop=mainloop)
    monkeypatch.setattr(tk, "Tk", MagicMock(return_value=root))
    monkeypatch.setattr(client_runner, "listen", peer_listener)
    monkeypatch.setattr(client_runner, "SignupFrontend", frontend)
    monkeypatch.setattr(client_runner, "SignupWorker", worker)
    monkeypatch.setattr(client_runner, "_open_backend", open_backend)

    client_runner.main(real_args(tmp_path))
    assert worker.call_args is not None
    factory, hints, name = cast(tuple[Callable[[], object], object, str], worker.call_args.args)
    peer_listener.assert_called_once_with(hints, "127.0.0.1", 8765, "/")
    assert name == "Alice"
    _ = factory()
    open_backend.assert_called_once_with("http://api:8000", "ws://alice:8765", tmp_path)
    frontend.assert_called_once_with(root, worker_instance)
    mainloop.assert_called_once_with()
    close_worker.assert_called_once_with()
    join_worker.assert_called_once_with()


def test_standalone_startup_opens_fresh_state_without_demo_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    for name in tuple(os.environ):
        if name == "ENABLE_DEMO" or name.startswith(("DEMO_", "INSPECTOR_", "SERVER_DEMO_", "SERVER_INSPECTOR_")):
            monkeypatch.delenv(name)

    workers: list[SignupWorker] = []

    @contextmanager
    def ephemeral_listener(hints: SyncHints, host: str, port: int, path: str) -> Generator[int]:
        assert (host, port, path) == ("127.0.0.1", 8765, "/")
        with listen(hints, host, 0, path) as bound_port:
            yield bound_port

    def mount_frontend(_root: tk.Tk, worker: SignupWorker) -> None:
        workers.append(worker)

    def check_startup() -> None:
        result = workers[0].results.get(timeout=5)
        assert isinstance(result, SignupResult)
        assert result.profile is None and result.error is None
        assert (tmp_path / "client.sqlite").is_file()

    monkeypatch.setattr(tk, "Tk", lambda: MagicMock(mainloop=check_startup))
    monkeypatch.setattr(client_runner, "SignupFrontend", mount_frontend)
    monkeypatch.setattr(client_runner, "listen", ephemeral_listener)
    # Omit --display-name so a first launch stops at the signup form.
    client_runner.main(real_args(tmp_path)[:-2])


@pytest.mark.parametrize("option", ["--server-url", "--websocket-url", "--data-dir"])
def test_missing_settings_stop_before_opening_window(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], option: str,
) -> None:
    root = MagicMock()
    monkeypatch.setattr(tk, "Tk", root)
    args = real_args(tmp_path)
    position = args.index(option)
    del args[position:position + 2]
    with pytest.raises(SystemExit) as error:
        client_runner.main(args)
    assert error.value.code == 2
    assert option in capsys.readouterr().err
    root.assert_not_called()
