from secrets import token_urlsafe
from typing import cast
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from .test_message_archive import MESSAGES, packet, setup_group
from .test_user_directory_and_key_packages import alice as alice, auth, bob as bob, client as client, engine as engine


def test_inspector_scope(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = token_urlsafe()
    monkeypatch.setenv("ENABLE_DEMO", " TRUE ")
    monkeypatch.setenv("DEMO_KEY", secret)
    headers = {"X-Demo-Key": secret}
    groups = "/api/groups/"
    assert client.get(groups, headers=headers).json() == []
    setup_group(client)
    assert client.get(MESSAGES, headers=headers).json() == []
    assert client.get(groups + "unknown/messages", headers=headers).status_code == 404
    for _ in range(2):
        assert client.put(f"{MESSAGES}/{uuid4()}", headers=auth("alice"), json=packet()).status_code == 200
    rows = cast(list[dict[str, object]], client.get(MESSAGES, headers=headers).json())
    assert [r["transcript_index"] for r in rows] == [1, 2]
    assert all(set(r) == {"message_id", "transcript_index", "group_id", *packet()} for r in rows)
    assert client.get(groups, headers=headers).json() == [
        dict(group_id="demo", group_name="Chat", active_epoch=0, last_transcript_index=2)]
    assert client.get(MESSAGES, headers=auth("bob")).status_code == 403
    for path in (groups, MESSAGES):
        for invalid in ({}, {"X-Demo-Key": "invalid"}):
            assert client.get(path, headers=invalid).status_code == 401
    schema = cast(dict[str, dict[str, dict[str, dict[str, object]]]], client.get("/openapi.json").json())
    for path, methods in schema["paths"].items():
        for method, spec in methods.items():
            if spec.get("security") != [{"HTTPBearer": []}]:
                continue
            url = path.replace("{group_id}", "demo").replace("{epoch}", "1")
            for param in cast(list[dict[str, str]], spec.get("parameters", [])):
                if param["in"] == "path":
                    url = url.replace("{" + param["name"] + "}", str(uuid4()))
            assert client.request(method, url, headers=headers).status_code == 401


@pytest.mark.parametrize("switch", [None, " FaLsE "])
def test_demo_key_has_no_access_when_disabled(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, switch: str | None,
) -> None:
    key = token_urlsafe()
    monkeypatch.setenv("DEMO_KEY", key)
    monkeypatch.setenv("SERVER_INSPECTOR_ENABLED", "true")
    monkeypatch.setenv("SERVER_INSPECTOR_KEY", key)
    if switch is None:
        monkeypatch.delenv("ENABLE_DEMO", raising=False)
    else:
        monkeypatch.setenv("ENABLE_DEMO", switch)
    setup_group(client)
    for path in ("/api/groups/", MESSAGES):
        assert client.get(path, headers={"X-Demo-Key": key}).status_code == 401
    assert client.put(f"{MESSAGES}/{uuid4()}", headers=auth("alice"), json=packet()).status_code == 200
    assert client.get(MESSAGES, headers=auth("alice")).status_code == 200
