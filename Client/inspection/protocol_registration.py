"""Renew a demo protocol listener's registration independently of chat."""

from collections.abc import Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import Event, Thread

import httpx


@dataclass(frozen=True, slots=True)
class ProtocolRegistration:
    url: str
    alias: str
    display_name: str
    key: str = field(repr=False)
    interval: float = 5.0

    @classmethod
    def from_env(cls, env: Mapping[str, str], display_name: str | None, key: str) -> "ProtocolRegistration | None":
        url = env.get("DEMO_PROTOCOL_REGISTRATION_URL")
        alias = env.get("DEMO_PROTOCOL_CLIENT_ALIAS")
        if url and alias and key and display_name:
            return cls(url, alias, display_name, key)
        return None


@contextmanager
def renew_registration(settings: ProtocolRegistration | None) -> Generator[None, None, None]:
    if settings is None:
        yield
        return

    stop = Event()

    def renew() -> None:
        with httpx.Client(timeout=2, trust_env=False) as client:
            while not stop.is_set():
                try:
                    _ = client.post(settings.url, headers={"X-Demo-Registration-Key": settings.key},
                                    json={"alias": settings.alias, "display_name": settings.display_name})
                except (httpx.HTTPError, httpx.InvalidURL, ValueError):
                    pass
                _ = stop.wait(settings.interval)

    worker = Thread(target=renew, name="protocol-registration", daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
