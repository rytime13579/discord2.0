#!/usr/bin/env python3
"""Remove the Compose demo's PostgreSQL and client SQLite volumes."""

import argparse
import json
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast


PROJECT_DIR = Path(__file__).resolve().parent
COMPOSE = ("compose", "--project-directory", str(PROJECT_DIR))
CLIENTS = ("alice", "bob", "edith", "fred", "greg")
STORAGE = {
    "db": ("chat-data", "/var/lib/postgresql/data"),
    **{name: (f"{name}-data", "/data") for name in CLIENTS},
}


def docker(*args: str, capture: bool = False) -> str:
    result = subprocess.run(
        ["docker", *args], cwd=PROJECT_DIR, check=True, text=True,
        stdout=subprocess.PIPE if capture else None,
    )
    return result.stdout if capture else ""


def json_object(value: object, description: str) -> Mapping[object, object]:
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object for {description}.")
    return cast(Mapping[object, object], value)


def required_name(value: object, description: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Expected a name for {description}.")
    return value


def demo_volumes() -> tuple[str, dict[str, str]]:
    data = docker(*COMPOSE, "config", "--format", "json", capture=True)
    config = json_object(cast(object, json.loads(data)), "the Compose configuration")
    project = required_name(config.get("name"), "the Compose project")
    services = json_object(config.get("services"), "Compose services")
    volumes = json_object(config.get("volumes"), "Compose volumes")
    names: dict[str, str] = {}
    for service, (key, target) in STORAGE.items():
        service_config = json_object(services.get(service), f"service {service}")
        mount_data = service_config.get("volumes")
        if not isinstance(mount_data, list):
            raise ValueError(f"Expected a list of mounts for {service}.")
        mounts = [json_object(entry, f"a mount for {service}") for entry in cast(Sequence[object], mount_data)]
        matches = [mount for mount in mounts if mount.get("target") == target]
        if len(matches) != 1 or matches[0].get("type") != "volume" or matches[0].get("source") != key:
            raise ValueError(f"{service} must mount the named demo volume {key} at {target}.")
        volume = json_object(volumes.get(key), f"volume {key}")
        if volume.get("external") or volume.get("driver_opts") or volume.get("driver", "local") != "local":
            raise ValueError(f"Refusing to remove {key}. Expected a Compose-managed local volume.")
        names[key] = required_name(volume.get("name"), f"volume {key}")
    if len(set(names.values())) != len(names):
        raise ValueError("Each demo service must have a separate volume.")
    return project, names


def existing_demo_volumes(project: str, volumes: dict[str, str]) -> list[str]:
    existing = set(docker("volume", "ls", "--quiet", capture=True).splitlines())
    owned: list[str] = []
    for key, name in volumes.items():
        if name not in existing:
            continue
        data = docker("volume", "inspect", "--format", "{{json .Labels}}", name, capture=True)
        labels = json_object(cast(object, json.loads(data)) or {}, f"labels on volume {name}")
        if labels.get("com.docker.compose.project") != project or labels.get("com.docker.compose.volume") != key:
            raise ValueError(f"Refusing to remove {name}. Its Compose labels do not match this demo.")
        owned.append(name)
    return owned


def remove_browser_display(project: str) -> None:
    # The browser service is defined in a temporary launcher override.
    containers = docker(
        "container", "ls", "--all", "--quiet",
        "--filter", f"label=com.docker.compose.project={project}",
        "--filter", "label=com.docker.compose.service=demo-display", capture=True,
    ).splitlines()
    if containers:
        _ = docker("container", "stop", *containers)
        _ = docker("container", "rm", *containers)


class ResetOptions(argparse.Namespace):
    dry_run: bool = False
    yes: bool = False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    _ = options.add_argument("--dry-run", action="store_true", help="Show the volumes without changing Docker state.")
    _ = options.add_argument("--yes", action="store_true", help="Skip the confirmation prompt.")
    args = ResetOptions()
    _ = parser.parse_args(namespace=args)

    if not any((PROJECT_DIR / name).is_file() for name in ("compose.yaml", "compose.yml")):
        parser.error("Place reset_demo.py in the project directory beside compose.yaml.")

    try:
        project, volumes = demo_volumes()
        owned = existing_demo_volumes(project, volumes)
        if not owned:
            print(f"No demo database volumes exist for {project}.")
            return 0

        print(f"Compose project: {project}", flush=True)
        print("These volumes and all their accounts and chat history will be deleted:", flush=True)
        for volume in owned:
            print(f"  {volume}", flush=True)
        if args.dry_run:
            return 0

        if not args.yes:
            try:
                answer = input("Type the Compose project name to reset it: ")
            except EOFError:
                answer = ""
            if answer != project:
                print("Reset cancelled.")
                return 1

        remove_browser_display(project)
        _ = docker(*COMPOSE, "--project-name", project, "down")
        # Docker refuses to remove volumes still held by another container.
        # No force flag, pruning, or bind mount deletion is used.
        for volume in existing_demo_volumes(project, volumes):
            _ = docker("volume", "rm", volume)

    except FileNotFoundError:
        print("Reset failed: Docker is not installed or is missing from PATH.", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as exc:
        print(f"Reset stopped because Docker returned exit status {exc.returncode}.", file=sys.stderr)
        return 1
    except (ValueError, KeyError, TypeError) as exc:
        print(f"Reset failed: {exc}", file=sys.stderr)
        return 1

    print("Demo reset complete. Run your normal demo launcher to create a fresh database and client accounts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
