import os
import subprocess
import sys
from pathlib import Path
from secrets import token_urlsafe

import pytest
from fastapi.testclient import TestClient
from starlette.routing import Match
from starlette.types import Scope
from textwrap import dedent

from Server.main import app
from Server.routes.router import router


def test_app_starts_without_server_settings() -> None:
    env = os.environ.copy()
    for name in ("SERVER_DATABASE_URL", "SERVER_DEMO_IDENTITIES", "ENABLE_DEMO", "DEMO_KEY"):
        _ = env.pop(name, None)

    code = """
            from fastapi.testclient import TestClient
            from Server.main import app

            with TestClient(app) as client:
                assert client.get("/openapi.json").status_code == 200
            """
    _ = subprocess.run(
        [sys.executable, "-c", dedent(code)],
        cwd=Path(__file__).resolve().parents[2],
        env=env,
        check=True,
    )


def test_aggregate_router_uses_api_prefix() -> None:
    assert router.prefix == "/api"


@pytest.mark.parametrize("key", [None, " \t "])
def test_app_rejects_blank_demo_key_at_startup(monkeypatch: pytest.MonkeyPatch, key: str | None) -> None:
    monkeypatch.setenv("ENABLE_DEMO", " TRUE ")
    if key is None:
        monkeypatch.delenv("DEMO_KEY", raising=False)
    else:
        monkeypatch.setenv("DEMO_KEY", key)
    with pytest.raises(ValueError, match="DEMO_KEY must be nonblank"), TestClient(app):
        pytest.fail("The API started with a blank demo key.")


def test_app_rejects_invalid_demo_switch_without_disclosing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    key = token_urlsafe()
    monkeypatch.setenv("ENABLE_DEMO", "yes")
    monkeypatch.setenv("DEMO_KEY", key)
    with pytest.raises(ValueError, match="ENABLE_DEMO must be true or false") as error, TestClient(app):
        pytest.fail("The API started with an invalid demo switch.")
    assert key not in str(error.value)


def test_docs_returns_html() -> None:
    with TestClient(app) as client:
        response = client.get("/docs")

    assert response.status_code == 200
    assert response.headers["content-type"].split(";")[0] == "text/html"
    assert "<title>6200 Foward-Secure Group Messaging - Swagger UI</title>" in response.text


def test_openapi_exposes_title_and_paths() -> None:
    with TestClient(app) as client:
        response = client.get("/openapi.json")

    assert response.status_code == 200
    assert response.json()["info"]["title"] == "6200 Foward-Secure Group Messaging"
    assert isinstance(response.json()["paths"], dict)


def test_legacy_websocket_stream_is_absent() -> None:
    scope: Scope = {
        "type": "websocket",
        "path": "/api/messages/stream",
        "root_path": "",
        "headers": [],
        "app": app,
    }
    assert all(route.matches(scope)[0] != Match.FULL for route in app.routes)
