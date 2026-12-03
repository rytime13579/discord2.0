import sys
from pathlib import Path

import pytest

import run_demo


def test_default_launch_points_to_setup_when_dotenv_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "compose.yaml").touch()
    monkeypatch.setattr(run_demo, "ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["run_demo.py"])
    assert run_demo.main() == 1
    error = capsys.readouterr().err
    assert "Copy .env.example to .env" in error
    assert "POSTGRES_PASSWORD and CHAT_APP_PASSWORD" in error
    assert "README.md" in error
