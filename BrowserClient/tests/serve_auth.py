"""Serve the built browser app and the real FastAPI routes for PostgreSQL-backed integration tests."""

import os
from pathlib import Path
from shutil import which
from socket import AF_INET, SOCK_STREAM, socket
from subprocess import run
from threading import Thread
from time import monotonic, sleep

from alembic import command
from alembic.config import Config
from fastapi.staticfiles import StaticFiles
from sqlalchemy.engine import make_url
from uvicorn import Config as UvicornConfig
from uvicorn import Server

from Server.main import app

ROOT = Path(__file__).resolve().parents[2]
BROWSER = ROOT / "BrowserClient"


def main() -> int:
    database = os.getenv("SERVER_MIGRATION_TEST_URL")
    if os.getenv("RUN_POSTGRES_TESTS") != "1" or not database or make_url(database).database != "chat_demo_migration_test":
        raise RuntimeError("Run the browser authentication suite against the disposable migration test database")
    npm = which("npm.cmd" if os.name == "nt" else "npm")
    if npm is None:
        raise RuntimeError("npm is required for live browser authentication tests")
    build = run([npm, "run", "build"], cwd=BROWSER, check=False)
    if build.returncode:
        return build.returncode

    with socket(AF_INET, SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        os.environ.update(SERVER_DATABASE_URL=database, SERVER_BROWSER_ORIGIN=origin, SERVER_PUBLIC_SIGNUP_ENABLED="true",
                          SERVER_BROWSER_SESSION_SECONDS="30")
        command.upgrade(Config(str(ROOT / "Server" / "alembic.ini")), "head")
        app.mount("/", StaticFiles(directory=BROWSER / "dist", html=True))
        server = Server(UvicornConfig(app, log_level="warning"))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = monotonic() + 10
            while not server.started and thread.is_alive() and monotonic() < deadline:
                sleep(0.05)
            if not server.started:
                raise RuntimeError("FastAPI did not start for the browser authentication tests")
            return run([npm, "run", "test:auth"], cwd=BROWSER, check=False,
                       env=dict(os.environ, BROWSER_CLIENT_AUTH_URL=origin)).returncode
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            if thread.is_alive():
                raise RuntimeError("FastAPI did not stop after the browser authentication tests")


if __name__ == "__main__":
    raise SystemExit(main())
