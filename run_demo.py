#!/usr/bin/env python3
"""Check and launch the five-client demo on Linux or macOS. Python 3.10+."""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import webbrowser
from collections.abc import Iterator, Mapping, Sequence
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from typing import Literal, TypeAlias, TypeGuard, cast

from demo_config import get_demo_key

Environment: TypeAlias = Mapping[str, str]
DisplayMode: TypeAlias = Literal["native", "browser"]
JsonValue: TypeAlias = "str | int | bool | None | list[JsonValue] | dict[str, JsonValue]"


ROOT = Path(__file__).resolve().parent
CLIENTS = ("alice", "bob", "edith", "fred", "greg")
XAUTH_PROTOCOL = b"MIT-MAGIC-COOKIE-1"
AUTH_MOUNT = "/run/demo.Xauthority"
BROWSER_DOCKERFILE = """\
FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        fonts-dejavu-core novnc openbox websockify x11-utils x11vnc xvfb \
    && rm -rf /var/lib/apt/lists/*
"""
BROWSER_ENTRY = """\
set -eu
export DISPLAY=:0 XAUTHORITY=/run/demo.Xauthority
chmod 1777 /tmp/.X11-unix
rm -f /tmp/.X11-unix/X0 /tmp/.X0-lock
Xvfb :0 -screen 0 1600x1000x24 -nolisten tcp -auth "$XAUTHORITY" &
xvfb=$!
trap 'kill "$xvfb" ${wm:-} ${vnc:-} ${web:-} 2>/dev/null || true' EXIT
trap 'exit 0' TERM INT
for attempt in $(seq 1 40); do
    if xdpyinfo >/dev/null 2>&1; then break; fi
    sleep 0.25
done
xdpyinfo >/dev/null
openbox --sm-disable &
wm=$!
x11vnc -display :0 -auth "$XAUTHORITY" -localhost -rfbport 5900 \
    -passwdfile /run/demo-vnc-password -forever -shared -noxdamage -quiet &
vnc=$!
websockify --web /usr/share/novnc 6080 127.0.0.1:5900 &
web=$!
while kill -0 "$xvfb" "$wm" "$vnc" "$web" 2>/dev/null; do
    sleep 1
done
exit 1
"""
BROWSER_HEALTH = """\
import socket, urllib.request
with urllib.request.urlopen("http://127.0.0.1:6080/vnc.html", timeout=2) as response:
    assert response.status == 200
with socket.create_connection(("127.0.0.1", 5900), timeout=2):
    pass
"""
TK_PROBE = """\
import tkinter as tk
root = tk.Tk()
root.withdraw()
root.destroy()
"""


class StartupError(Exception):
    """An actionable launcher failure."""


def capture(args: Sequence[str], env: Environment, *, timeout: float = 15) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(args, cwd=ROOT, env=env, text=True, capture_output=True,
                              check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise StartupError(f"{args[0]} check failed: {error}") from error


def linux_distribution() -> str:
    try:
        return platform.freedesktop_os_release().get("PRETTY_NAME", "Linux")
    except (AttributeError, OSError):
        return platform.system()


def detected_shell(system: str, env: Environment) -> str:
    if system != "Windows" and shutil.which("ps"):
        try:
            result = capture(["ps", "-p", str(os.getppid()), "-o", "comm="], env)
            parent = Path(result.stdout.strip()).name.lstrip("-")
        except StartupError:
            parent = ""
        if parent in {"bash", "zsh", "fish", "nu", "nushell", "dash"}:
            return parent
    return Path(env.get("SHELL", "")).name or "unknown"


def describe_host(system: str, env: Environment) -> None:
    label = linux_distribution() if system == "Linux" else platform.platform()
    desktop = env.get("XDG_CURRENT_DESKTOP") or env.get("DESKTOP_SESSION")
    if not desktop:
        desktop = {"Darwin": "macOS desktop", "Windows": "Windows desktop"}.get(system, "unknown")
    session = env.get("XDG_SESSION_TYPE") or (
        "wayland" if env.get("WAYLAND_DISPLAY") else "x11" if env.get("DISPLAY") else "unknown"
    )
    print(f"Host: {label} ({platform.machine()})", flush=True)
    print(f"Desktop: {desktop} | Session: {session} | Shell: {detected_shell(system, env)}", flush=True)


def docker_checks(system: str, env: Environment) -> None:
    desktop_hint = ("Open Docker Desktop, wait for the engine to start, and check your Docker context."
                    if system in {"Darwin", "Windows"} else
                    "Check `systemctl status docker` for system Docker or `systemctl --user status docker` for rootless Docker.")
    if shutil.which("docker") is None:
        raise StartupError(f"Docker CLI is missing. Install Docker and the Compose plugin. {desktop_hint}")

    result = capture(["docker", "compose", "version", "--short"], env)
    version = re.search(r"(\d+)\.(\d+)\.(\d+)", result.stdout)
    if result.returncode or version is None or tuple(map(int, version.groups())) < (2, 24, 4):
        raise StartupError("Docker Compose 2.24.4 or newer is required. Check `docker compose version`.")

    result = capture(["docker", "info", "--format", "{{.OSType}}"], env)
    if result.returncode:
        detail = result.stderr.strip()
        lower = detail.lower()
        if system == "Linux" and ("permission denied" in lower or "access denied" in lower):
            raise StartupError(
                "This desktop user cannot access the Docker socket. Check `id -nG` and Docker group "
                + "membership, then sign out and back in. For rootless Docker, select its context. "
                + "Run this launcher as your desktop user."
            )
        raise StartupError(f"Docker Engine is unavailable. {desktop_hint}\n{detail}")
    if result.stdout.strip() != "linux":
        raise StartupError("The selected Docker Engine must run Linux containers.")

    endpoint = env.get("DOCKER_HOST")
    if not endpoint or env.get("DOCKER_CONTEXT"):
        result = capture(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], env)
        if result.returncode:
            raise StartupError("Could not inspect the Docker context. Check `docker context ls`.")
        endpoint = result.stdout.strip()
    if not endpoint.startswith(("unix://", "npipe://")):
        raise StartupError("Select a local Docker Engine or Docker Desktop context. The demo uses local display mounts.")
    print(f"Docker Engine: Linux containers | Compose: {version.group(0)}", flush=True)


def xauthority_files(env: Environment) -> Iterator[Path]:
    if env.get("XAUTHORITY"):
        yield Path(env["XAUTHORITY"]).expanduser()
    yield Path.home() / ".Xauthority"
    if shutil.which("pgrep") is None:
        return
    result = capture(["pgrep", "-u", str(os.getuid()), "-x", "Xwayland|Xorg|X"], env)
    for pid in result.stdout.splitlines():
        try:
            args = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        for flag, argument in zip(args, args[1:]):
            if flag == b"-auth" and argument:
                yield Path(os.fsdecode(argument))


def native_auth(env: Environment, cookie: Path) -> str:
    display = env.get("DISPLAY", "").removeprefix("unix/").removeprefix("unix")
    match = re.fullmatch(r":(\d+)(?:\.\d+)?", display)
    if match is None:
        raise StartupError("No local X11 DISPLAY found. Run from your desktop, or choose browser mode.")
    number = match.group(1)
    if not Path(f"/tmp/.X11-unix/X{number}").is_socket():
        raise StartupError(f"The X11 socket for {display} is missing. Check X11 or XWayland.")
    missing = [name for name in ("xauth", "xdpyinfo") if not shutil.which(name)]
    if missing:
        raise StartupError(f"Missing native display tools: {', '.join(missing)}.")

    probe_env = dict(env, DISPLAY=display, XAUTHORITY=str(cookie))
    if capture(["xdpyinfo"], probe_env, timeout=5).returncode == 0:
        return display

    for source in dict.fromkeys(xauthority_files(env)):
        if not source.is_file() or source == cookie:
            continue
        listed = capture(["xauth", "-f", str(source), "nlist"], env)
        for record in listed.stdout.splitlines():
            fields = record.split()
            if (len(fields) < 8 or fields[-5] != number.encode().hex()
                    or fields[-3] != XAUTH_PROTOCOL.hex() or not record[:4].isalnum()):
                continue
            _ = cookie.write_bytes(b"")
            merged = subprocess.run(
                ["xauth", "-q", "-f", str(cookie), "nmerge", "-"],
                cwd=ROOT, env=env, input=f"ffff{record[4:]}\n",
                text=True, capture_output=True, timeout=10, check=False,
            )
            if merged.returncode == 0 and cookie.stat().st_size:
                probe_env = dict(env, DISPLAY=display, XAUTHORITY=str(cookie))
                if capture(["xdpyinfo"], probe_env, timeout=5).returncode == 0:
                    return display
    raise StartupError(f"No usable cookie for {display}. Check the graphical session and XAUTHORITY.")


def private_write(path: Path, data: bytes) -> None:
    _ = path.write_bytes(data)
    path.chmod(0o600)


def browser_cookie(path: Path) -> None:
    fields = (b"", b"0", XAUTH_PROTOCOL, secrets.token_bytes(16))
    private_write(path, b"\xff\xff" + b"".join(struct.pack("!H", len(field)) + field for field in fields))
    # The directory remains private on the host. Compose clients can read their bind-mounted cookie.
    path.chmod(0o444)


def yaml_value(value: JsonValue) -> str:
    return json.dumps(nested_dollars(value))


def nested_dollars(value: JsonValue) -> JsonValue:
    if isinstance(value, str):
        return value.replace("$", "$$")
    if isinstance(value, dict):
        return {key: nested_dollars(item) for key, item in value.items()}
    if isinstance(value, list):
        return [nested_dollars(item) for item in value]
    return value


def bind(source: Path, target: str) -> dict[str, JsonValue]:
    return {"type": "bind", "source": str(source), "target": target,
            "read_only": True, "bind": {"create_host_path": False}}


def socket_mount() -> dict[str, JsonValue]:
    return {"type": "volume", "source": "demo-display-socket", "target": "/tmp/.X11-unix"}


def browser_override(directory: Path, port: int) -> tuple[Path, str]:
    cookie = directory / "Xauthority"
    password_file = directory / "vnc-password"
    password = secrets.token_hex(4)
    browser_cookie(cookie)
    private_write(password_file, (password + "\n").encode())
    build_dir = directory / "image"
    build_dir.mkdir()
    _ = (build_dir / "Dockerfile").write_text(BROWSER_DOCKERFILE, encoding="utf-8")
    entry = directory / "desktop.sh"
    _ = entry.write_text(BROWSER_ENTRY, encoding="utf-8", newline="\n")
    auth_mount = bind(cookie, AUTH_MOUNT)
    desktop: dict[str, JsonValue] = {
        "build": {"context": str(build_dir)},
        "init": True,
        "entrypoint": ["/bin/sh", "/run/demo-desktop.sh"],
        "environment": {"DISPLAY": ":0", "XAUTHORITY": AUTH_MOUNT},
        "ports": [{"target": 6080, "published": str(port), "host_ip": "127.0.0.1"}],
        "volumes": [socket_mount(), auth_mount, bind(password_file, "/run/demo-vnc-password"),
                    bind(entry, "/run/demo-desktop.sh")],
        "healthcheck": {"test": ["CMD", "python3", "-c", BROWSER_HEALTH],
                        "interval": "2s", "timeout": "4s", "retries": 30},
    }
    yaml = ["services:", f"  demo-display: {yaml_value(desktop)}"]
    for name in CLIENTS:
        mounts: list[JsonValue] = [socket_mount(), auth_mount, {"type": "volume", "source": f"{name}-data", "target": "/data"}]
        yaml.extend([
            f"  {name}:",
            f"    environment: {yaml_value({'DISPLAY': ':0', 'XAUTHORITY': AUTH_MOUNT})}",
            '    depends_on: {"demo-display": {"condition": "service_healthy"}}',
            f"    volumes: !override {yaml_value(mounts)}",
        ])
    yaml.extend(["volumes:", "  demo-display-socket: {}"])
    override = directory / "display.compose.yaml"
    _ = override.write_text("\n".join(yaml) + "\n", encoding="utf-8")
    return override, password


def compose_command(base: Path, override: Path | None = None) -> list[str]:
    args = ["docker", "compose", "--project-directory", str(ROOT), "-f", str(base)]
    local_override = ROOT / "compose.override.yaml"
    if local_override.is_file():
        args.extend(("-f", str(local_override)))
    if override is not None:
        args.extend(("-f", str(override)))
    return args


def is_json_object(value: object) -> TypeGuard[Mapping[object, object]]:
    return isinstance(value, dict)


def is_json_array(value: object) -> TypeGuard[Sequence[object]]:
    return isinstance(value, list)


def json_object(value: object) -> Mapping[object, object]:
    return value if is_json_object(value) else {}


def volume_sources(value: object) -> dict[str, object]:
    if not is_json_array(value):
        return {}
    sources: dict[str, object] = {}
    for entry in value:
        mount = json_object(entry)
        target = mount.get("target")
        if isinstance(target, str):
            sources[target] = mount.get("source")
    return sources


def compose_config(command: Sequence[str], env: Environment, mode: DisplayMode) -> None:
    result = capture([*command, "config", "--format", "json"], env)
    if result.returncode:
        raise StartupError(f"Compose configuration failed. Check .env and compose.yaml.\n{result.stderr.strip()}")
    config = cast(object, json.loads(result.stdout))
    services = json_object(json_object(config).get("services"))
    missing = set(CLIENTS) | {"api", "db", "migrate"}
    missing.difference_update(services)
    if missing:
        raise StartupError(f"Compose is missing demo services: {', '.join(sorted(missing))}.")
    api_env = json_object(json_object(services["api"]).get("environment"))
    _ = get_demo_key({key: value for key, value in api_env.items()
                      if isinstance(key, str) and isinstance(value, str)})
    if mode == "browser":
        for name in CLIENTS:
            client = json_object(services[name])
            mounts = volume_sources(client.get("volumes"))
            dependencies = json_object(client.get("depends_on"))
            if (mounts.get("/tmp/.X11-unix") != "demo-display-socket"
                    or mounts.get("/data") != f"{name}-data"
                    or json_object(dependencies.get("api")).get("condition") != "service_healthy"
                    or json_object(dependencies.get("demo-display")).get("condition") != "service_healthy"):
                raise StartupError(f"Unexpected Compose display or data mount for {name}.")


def browser_url(port: int) -> str:
    return f"http://127.0.0.1:{port}/vnc.html?autoconnect=1&resize=scale"


def open_viewer_when_ready(port: int, cancel: threading.Event) -> None:
    for _ in range(120):
        if cancel.is_set():
            return
        connection = HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            connection.request("GET", "/vnc.html")
            ready = connection.getresponse().status == 200
        except (HTTPException, OSError):
            ready = False
        finally:
            connection.close()
        if ready:
            if not cancel.is_set():
                _ = webbrowser.open(browser_url(port))
            return
        if cancel.wait(1):
            return


def run_attached(
    command: Sequence[str], env: Environment, port: int | None = None,
    password: str | None = None, *, open_browser: bool = True,
) -> int:
    cancel = threading.Event()
    if port is not None:
        print(f"Browser desktop: {browser_url(port)}", flush=True)
        print(f"Desktop password: {password}", flush=True)
        if open_browser:
            threading.Thread(target=open_viewer_when_ready, args=(port, cancel), daemon=True).start()
    print("Starting database, migrations, API, and five clients. Press Ctrl+C to stop.", flush=True)
    try:
        return subprocess.call([*command, "up", "--no-build"], cwd=ROOT, env=env)
    finally:
        cancel.set()


def select_browser_port(requested: int) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind(("127.0.0.1", requested))
        except OSError as error:
            raise StartupError(f"Browser port {requested} is unavailable. Use --browser-port 0 for a free port.") from error
        address = cast(tuple[str, int], listener.getsockname())
        return address[1]


def build(command: Sequence[str], env: Environment, mode: DisplayMode) -> None:
    services = ["api", "alice", "inspector", "inspector-backend", *([] if mode == "native" else ["demo-display"])]
    if subprocess.call([*command, "build", *services], cwd=ROOT, env=env):
        raise StartupError("Image build failed. Check registry connectivity, available disk space, and the Docker build output.")


class LaunchOptions(argparse.Namespace):
    mode: Literal["auto", "native", "browser"] = "auto"
    check: bool = False
    browser_port: int = 0
    no_open: bool = False


def main() -> int:
    args = LaunchOptions()
    parser = argparse.ArgumentParser(description=__doc__)
    _ = parser.add_argument("--mode", choices=("auto", "native", "browser"), default=args.mode)
    _ = parser.add_argument("--check", action="store_true", help="Check host, Docker, and Compose without building or starting containers.")
    _ = parser.add_argument("--browser-port", type=int, default=args.browser_port, help="Loopback port for the browser desktop. Default: choose a free port.")
    _ = parser.add_argument("--no-open", action="store_true", help="Print the browser URL without opening a browser tab.")
    _ = parser.parse_args(namespace=args)
    if not 0 <= args.browser_port <= 65535:
        parser.error("--browser-port must be between 0 and 65535")

    env = os.environ.copy()
    system = platform.system()
    try:
        describe_host(system, env)
        base = next((ROOT / name for name in ("compose.yaml", "compose.yml") if (ROOT / name).is_file()), None)
        if base is None:
            raise StartupError("Put run_demo.py next to compose.yaml in the project checkout.")
        if not (ROOT / ".env").is_file():
            raise StartupError(
                "Missing .env. Copy .env.example to .env and replace POSTGRES_PASSWORD and CHAT_APP_PASSWORD "
                + "with separate random hexadecimal passwords. See README.md for the full demo setup."
            )
        docker_checks(system, env)
        if args.mode == "native" and system != "Linux":
            raise StartupError("Native display mode requires Linux X11/XWayland. Use --mode browser.")
        if system == "Linux" and os.getuid() == 0:
            raise StartupError("Run this as your logged-in user so client volume ownership and desktop credentials match.")

        if hasattr(os, "getuid"):
            env["DEMO_CLIENT_UID"] = str(os.getuid())
            env["DEMO_CLIENT_GID"] = str(os.getgid())
        env["SERVER_PUBLIC_SIGNUP_ENABLED"] = "true"
        _ = env.setdefault("SERVER_DEMO_IDENTITIES", "[]")

        # A project-local temporary path works with Docker Desktop's checkout sharing.
        with tempfile.TemporaryDirectory(prefix=".demo-launch-", dir=ROOT) as temp:
            directory = Path(temp)
            _ = (directory / ".gitignore").write_text("*\n", encoding="utf-8")
            mode = args.mode if args.mode != "auto" else ("native" if system == "Linux" else "browser")
            command = compose_command(base)
            port: int | None = None
            password: str | None = None
            if mode == "native":
                try:
                    cookie = directory / "native.Xauthority"
                    private_write(cookie, b"")
                    env["DISPLAY"] = native_auth(env, cookie)
                    env["DEMO_XAUTHORITY"] = str(cookie)
                except (StartupError, OSError, subprocess.TimeoutExpired) as error:
                    if args.mode == "native":
                        raise
                    print(f"Native display check failed: {error}\nUsing the browser desktop.", flush=True)
                    mode = "browser"
            if mode == "native":
                compose_config(command, env, mode)
                if not args.check:
                    build(command, env, mode)
                    try:
                        probe = capture([*command, "run", "--rm", "--no-deps", "-T", "--entrypoint", "python",
                                         "alice", "-c", TK_PROBE], env, timeout=45)
                        if probe.returncode:
                            raise StartupError(f"Tkinter could not connect from the Alice container.\n{probe.stderr.strip()}")
                    except StartupError as error:
                        if args.mode == "native":
                            raise
                        print(f"Native display check failed: {error}\nUsing the browser desktop.", flush=True)
                        mode = "browser"
            if mode == "browser":
                port = select_browser_port(args.browser_port)
                override, password = browser_override(directory, port)
                command = compose_command(base, override)
                compose_config(command, env, mode)
                if not args.check:
                    build(command, env, mode)

            print(f"Display mode: {mode}", flush=True)
            if args.check:
                print("Host and Compose checks passed. Container build and startup were skipped.")
                return 0
            status = run_attached(command, env, port, password, open_browser=not args.no_open)
            if status:
                raise StartupError("Compose exited unsuccessfully. Check the service output above and run `docker compose ps -a`.")
            return 0
    except KeyboardInterrupt:
        return 130
    except (StartupError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"Demo launch failed: {error}", file=sys.stderr)
        if system == "Darwin":
            print("macOS checks: Docker Desktop running, local Desktop context, and repository folder shared with Docker.", file=sys.stderr)
        elif system == "Linux":
            print("Linux checks: Docker socket permissions, local context, and X11 authorization for native mode.", file=sys.stderr)
            if "cachy" in linux_distribution().lower():
                print("CachyOS: native mode uses xorg-xauth, xorg-xdpyinfo, and an active X11/XWayland session.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
