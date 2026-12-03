"""Read the shared demo switch and credential."""

from collections.abc import Mapping


def get_demo_key(env: Mapping[str, str]) -> str | None:
    enabled = env.get("ENABLE_DEMO", "false").strip().casefold()
    if enabled == "false":
        return None
    if enabled != "true":
        raise ValueError("ENABLE_DEMO must be true or false.")
    key = env.get("DEMO_KEY", "")
    if not key.strip():
        raise ValueError("DEMO_KEY must be nonblank when ENABLE_DEMO is true.")
    return key
