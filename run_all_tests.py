#!/usr/bin/env python3
"""Install test dependencies, then run the Python and web checks."""

import argparse
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from secrets import token_hex
from shutil import which
from tempfile import TemporaryDirectory
from uuid import uuid4


ROOT = Path(__file__).resolve().parent
PYTEST = (sys.executable, "-m", "pytest", "-q", "-ra")
DATABASE_SUITES = ("Server/tests",)
BROWSER_INTEGRATION_SUITE = (sys.executable, "-m", "BrowserClient.tests.serve_auth")


class TestOptions(argparse.Namespace):
    with_browser_deps: bool = False


def check(label: str, command: Sequence[str], env: Mapping[str, str], *, cwd: Path = ROOT) -> bool:
    print(f"Running {label}", flush=True)
    try:
        status = subprocess.run(command, cwd=cwd, env=env, check=False).returncode
    except OSError as error:
        print(f"{label} could not run: {error}", file=sys.stderr, flush=True)
        return False
    if status:
        print(f"{label} exited with status {status}.", file=sys.stderr, flush=True)
    return status == 0


def compose(
    command: Sequence[str], env: Mapping[str, str], *, capture: bool = False, timeout: int = 30,
) -> str:
    result = subprocess.run(
        command, cwd=ROOT, env=env, check=True, text=True, stdout=subprocess.PIPE if capture else None,
        timeout=timeout,
    )
    return result.stdout.strip() if capture else ""


def run_database_suites(env: Mapping[str, str]) -> bool:
    project = f"group-chat-tests-{uuid4().hex}"
    # An explicit env file and Compose project keep the local deployment's configuration out of this run.
    docker_env = dict(env, POSTGRES_PASSWORD=token_hex(24), CHAT_APP_PASSWORD=token_hex(24),
                      COMPOSE_PROJECT_NAME=project)
    with TemporaryDirectory(prefix="group-chat-tests-") as directory:
        env_file = Path(directory) / "test.env"
        _ = env_file.write_text("", encoding="utf-8")
        override = Path(directory) / "ports.yaml"
        _ = override.write_text('services:\n  db:\n    ports: ["127.0.0.1::5432"]\n', encoding="utf-8")
        command = [
            "docker", "compose", "--project-directory", str(ROOT), "--env-file", str(env_file),
            "--project-name", project, "-f", str(ROOT / "compose.yaml"), "-f", str(override),
        ]

        started = False
        cleaned = True
        passed = False
        blocked = False
        try:
            _ = compose(["docker", "compose", "version"], docker_env)
            print(f"Starting PostgreSQL for integration suites in {project}", flush=True)
            started = True
            _ = compose([*command, "up", "-d", "--wait", "--wait-timeout", "90", "db"], docker_env, timeout=180)
            address = compose([*command, "port", "db", "5432"], docker_env, capture=True)
            host, _, port = address.rpartition(":")
            if host != "127.0.0.1" or not port.isdecimal():
                raise ValueError("Docker did not publish a loopback port for the test database.")
            _ = compose([
                *command, "exec", "-T", "--user", "postgres", "db", "psql", "-U", "postgres", "-d", "postgres",
                "-v", "ON_ERROR_STOP=1", "-c",
                "CREATE DATABASE chat_demo_migration_test OWNER chat_demo_app TEMPLATE template0",
            ], docker_env)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError) as error:
            blocked = True
            print(
                "BLOCKED: Server PostgreSQL tests require Docker Compose and a ready database. "
                + f"Check `docker compose version` and `docker info`, then rerun `python run_all_tests.py`. {error}",
                file=sys.stderr, flush=True,
            )
        else:
            app_url = f"postgresql+psycopg://chat_demo_app:{docker_env['CHAT_APP_PASSWORD']}@{address}"
            live_env = dict(env, RUN_POSTGRES_TESTS="1", SERVER_DATABASE_URL=f"{app_url}/chat_demo",
                            SERVER_MIGRATION_TEST_URL=f"{app_url}/chat_demo_migration_test")
            passed = check("Server tests with PostgreSQL", [*PYTEST, *DATABASE_SUITES], live_env)
        finally:
            if started:
                try:
                    _ = compose([*command, "down", "--volumes"], docker_env, timeout=60)
                except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                    print(f"Cleanup failed for the test project {project}: {error}", file=sys.stderr, flush=True)
                    cleaned = False
        if blocked:
            _ = check("Server tests without PostgreSQL", [*PYTEST, *DATABASE_SUITES], env)
        return passed and cleaned


def install_test_dependencies(npm: str, env: Mapping[str, str], *, with_browser_deps: bool) -> bool:
    if not check("Python test dependency installation", (
        sys.executable, "-m", "pip", "install", "-r", "Server/requirements-dev.txt", "basedpyright",
    ), env):
        print("Use a Python virtual environment with pip, then rerun this command.", file=sys.stderr)
        return False

    # BrowserClient references SecurityTS as a local npm package.
    for name in ("SecurityTS", "BrowserClient"):
        if not check(f"{name} dependency installation", (npm, "ci"), env, cwd=ROOT / name):
            return False

    chromium = env.get("BROWSER_CLIENT_CHROMIUM_PATH")
    if chromium:
        if not Path(chromium).is_absolute() or which(chromium) is None:
            print("BROWSER_CLIENT_CHROMIUM_PATH must point to an executable Chromium binary.",
                  file=sys.stderr)
            return False
        return True

    playwright = [npm, "exec", "--", "playwright", "install"]
    if with_browser_deps:
        playwright.append("--with-deps")
    return check("Playwright Chromium installation", [*playwright, "chromium"], env,
                 cwd=ROOT / "BrowserClient")


def run_web_suites(npm: str, env: Mapping[str, str]) -> bool:
    web_env = dict(env, SECURITY_INTEROP_PYTHON=sys.executable)
    browser = ROOT / "BrowserClient"
    security = ROOT / "SecurityTS"
    checks = (
        ("BrowserClient production browser tests", (npm, "test"), browser),
        ("BrowserClient TypeScript", (npm, "run", "typecheck"), browser),
        ("SecurityTS tests", (npm, "test"), security),
        ("SecurityTS Python interoperability", (npm, "run", "test:interop"), security),
        ("SecurityTS TypeScript", (npm, "run", "typecheck"), security),
        ("SecurityTS browser TypeScript", (npm, "run", "typecheck:browser"), security),
    )
    results = [check(label, command, web_env, cwd=directory) for label, command, directory in checks]
    return all(results)


class Options(argparse.Namespace):
    with_browser_deps: bool = False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    _ = parser.add_argument(
        "--with-browser-deps", action="store_true",
        help="Ask Playwright to also install Chromium system libraries on supported platforms.",
    )
    options = Options()
    _ = parser.parse_args(namespace=options)
    npm = which("npm.cmd" if os.name == "nt" else "npm")
    if npm is None:
        print("Install Node.js and npm, then rerun this command.", file=sys.stderr)
        return 1

    env = dict(os.environ, RUN_POSTGRES_TESTS="0")
    for key in ("SERVER_DATABASE_URL", "SERVER_MIGRATION_TEST_URL", "SERVER_PUBLIC_SIGNUP_ENABLED",
                "SERVER_BROWSER_ORIGIN", "SERVER_BROWSER_SESSION_SECONDS"):
        _ = env.pop(key, None)
    if not install_test_dependencies(npm, env, with_browser_deps=options.with_browser_deps):
        return 1
    results = [
        check("SecurityPY tests", [*PYTEST, "SecurityPY/tests"], env),
        run_database_suites(env),
        check("BrowserClient integration over HTTPS with PostgreSQL", BROWSER_INTEGRATION_SUITE, env),
        run_web_suites(npm, env),
        check("repository-wide BasedPyright", [sys.executable, "-m", "basedpyright", "--pythonpath", sys.executable], env),
    ]
    return 0 if all(results) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
