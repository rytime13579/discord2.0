from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
import pytest

from Server.main import app
from Server.services.browser_auth import COOKIE

from .test_browser_auth import HEADERS, ORIGIN, auth, bind, browser_settings as browser_settings
from .test_user_directory_and_key_packages import engine as engine


@pytest.mark.parametrize("origin", [None, "https://elsewhere.test", ORIGIN])
def test_handshake_rejects_wrong_origin_or_unenrolled_sessions(origin: str | None) -> None:
    with TestClient(app, base_url=ORIGIN) as client:
        pending = auth(client, "signup")
        if origin != ORIGIN:
            _ = bind(client, Ed25519PrivateKey.generate(), pending)
        token = client.cookies.get(COOKIE)
        assert token is not None
        headers = {"Cookie": f"{COOKIE}={token}"}
        if origin is not None:
            headers["Origin"] = origin
        with pytest.raises(WebSocketDisconnect) as closed, client.websocket_connect("/api/browser/live", headers=headers):
            pytest.fail("Unauthorized WebSocket opened")
        assert closed.value.code == 1008
        assert client.post("/api/browser/signout", headers=HEADERS).status_code == 204
