from collections.abc import Mapping, Sequence
from pathlib import Path
from subprocess import CalledProcessError

import pytest

import run_all_tests as runner


@pytest.mark.parametrize(
    "failure",
    [None, "repository-wide BasedPyright", "BrowserClient production browser tests", "SecurityTS Python interoperability",
     "BrowserClient integration over HTTPS with PostgreSQL"],
)
def test_main_selects_all_suites_and_propagates_failure(
    monkeypatch: pytest.MonkeyPatch, failure: str | None,
) -> None:
    commands: list[tuple[tuple[str, ...], Path]] = []

    def check(label: str, command: Sequence[str], env: Mapping[str, str], *, cwd: Path = runner.ROOT) -> bool:
        commands.append((tuple(command), cwd))
        assert env["RUN_POSTGRES_TESTS"] == "0"
        assert "SERVER_DATABASE_URL" not in env
        if cwd == runner.ROOT / "SecurityTS":
            assert env["SECURITY_INTEROP_PYTHON"] == runner.PYTEST[0]
        return label != failure

    def database_suites(env: Mapping[str, str]) -> bool:
        return check("PostgreSQL tests", [*runner.PYTEST, "Server/tests"], env)

    def find_npm(_name: str) -> str:
        return "npm"

    monkeypatch.setenv("SERVER_DATABASE_URL", "developer-db")
    monkeypatch.setattr(runner, "which", find_npm)
    monkeypatch.setattr(runner, "check", check)
    monkeypatch.setattr(runner, "run_database_suites", database_suites)
    assert runner.main() == (0 if failure is None else 1)
    assert commands == [
        ((*runner.PYTEST, "tests", "SecurityPY/tests"), runner.ROOT),
        ((*runner.PYTEST, "Server/tests"), runner.ROOT),
        (runner.BROWSER_INTEGRATION_SUITE, runner.ROOT),
        (("npm", "test"), runner.ROOT / "BrowserClient"),
        (("npm", "run", "typecheck"), runner.ROOT / "BrowserClient"),
        (("npm", "test"), runner.ROOT / "SecurityTS"),
        (("npm", "run", "test:interop"), runner.ROOT / "SecurityTS"),
        (("npm", "run", "typecheck"), runner.ROOT / "SecurityTS"),
        (("npm", "run", "typecheck:browser"), runner.ROOT / "SecurityTS"),
        ((runner.PYTEST[0], "-m", "basedpyright", "--pythonpath", runner.PYTEST[0]), runner.ROOT),
    ]


def test_missing_npm_reports_required_web_suites_blocked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    def find_npm(_name: str) -> None:
        return None

    monkeypatch.setattr(runner, "which", find_npm)
    assert not runner.run_web_suites({})
    assert "BLOCKED: BrowserClient and SecurityTS checks require npm on PATH." in capsys.readouterr().err


@pytest.mark.parametrize("failure", [None, "startup", "exposed db", "browser", "cleanup"])
def test_https_browser_runner_owns_its_deployment(monkeypatch: pytest.MonkeyPatch, failure: str | None) -> None:
    from subprocess import CompletedProcess

    from BrowserClient.tests import serve_auth

    phases: list[str] = []

    def compose(command: Sequence[str], env: Mapping[str, str], *, capture: bool = False, timeout: int = 30) -> str:
        assert env["COMPOSE_PROJECT_NAME"].startswith("group-chat-browser-tests-")
        assert env["CHAT_APP_PASSWORD"] != "developer-password"
        assert env["SERVER_BROWSER_ORIGIN"] == "https://localhost:" + env["BROWSER_HTTPS_PORT"]
        assert Path(command[command.index("--env-file") + 1]).read_text() == ""
        assert timeout >= 30
        if "up" in command:
            assert "--build" in command and "--wait" in command
            phases.append("startup")
            if failure == "startup":
                raise CalledProcessError(2, "compose up")
        elif "ps" in command:
            assert capture
            service = command[-1]
            phases.append(service)
            return "127.0.0.1:15432->5432/tcp" if failure == "exposed db" and service == "db" else ""
        elif "exec" in command:
            assert capture and command[-1] == "/data/caddy/pki/authorities/local/root.crt"
            phases.append("ca")
            return "test CA"
        else:
            assert command[-2:] == ["down", "--volumes"]
            phases.append("cleanup")
            if failure == "cleanup":
                raise CalledProcessError(2, "compose down")
        return ""

    def verify_https(port: int, ca: Path) -> str:
        phases.append("tls")
        assert port == 45124
        assert ca.read_text() == "test CA\n"
        return "test fingerprint"

    def run(command: Sequence[str], *, cwd: Path, check: bool, env: Mapping[str, str]) -> CompletedProcess[bytes]:
        assert tuple(command) == ("npm", "run", "test:auth")
        assert cwd == serve_auth.BROWSER and not check
        assert env["BROWSER_CLIENT_AUTH_URL"] == env["SERVER_BROWSER_ORIGIN"]
        assert env["BROWSER_CLIENT_TEST_CERT_KEY"] == "test fingerprint"
        assert Path(env["NODE_EXTRA_CA_CERTS"]).read_text() == "test CA\n"
        phases.append("browser")
        return CompletedProcess(command, 2 if failure == "browser" else 0)

    def find_npm(_name: str) -> str:
        return "npm"

    monkeypatch.setenv("CHAT_APP_PASSWORD", "developer-password")
    monkeypatch.setattr(serve_auth, "which", find_npm)
    monkeypatch.setattr(serve_auth, "test_port", lambda: 45124)
    monkeypatch.setattr(serve_auth, "compose", compose)
    monkeypatch.setattr(serve_auth, "verify_https", verify_https)
    monkeypatch.setattr(serve_auth, "run", run)
    if failure in {"startup", "cleanup"}:
        with pytest.raises(CalledProcessError):
            _ = serve_auth.main()
    elif failure == "exposed db":
        with pytest.raises(RuntimeError, match="must keep db private"):
            _ = serve_auth.main()
    else:
        assert serve_auth.main() == (2 if failure == "browser" else 0)
    assert phases == (["startup", "cleanup"] if failure == "startup" else
                      ["startup", "db", "cleanup"] if failure == "exposed db" else
                      ["startup", "db", "api", "ca", "tls", "browser", "cleanup"])


@pytest.mark.parametrize("failure", [None, "test", "startup", "cleanup"])
def test_database_readiness_and_cleanup(
    monkeypatch: pytest.MonkeyPatch, failure: str | None,
) -> None:
    phases: list[str] = []
    project_names: list[str] = []
    temp_paths: list[Path] = []

    def compose(command: Sequence[str], env: Mapping[str, str], *, capture: bool = False, timeout: int = 30) -> str:
        if command[-1] == "version":
            return ""
        project = command[command.index("--project-name") + 1]
        project_names.append(project)
        assert project.startswith("group-chat-tests-") and project != "developer-deployment"
        assert env["COMPOSE_PROJECT_NAME"] == project
        assert env["CHAT_APP_PASSWORD"] != "developer-password"
        env_file = Path(command[command.index("--env-file") + 1])
        temp_paths.append(env_file)
        assert env_file.read_text() == ""
        assert timeout >= 30
        if "up" in command:
            assert command[-6:] == ["up", "-d", "--wait", "--wait-timeout", "90", "db"]
            phases.append("startup")
            if failure == "startup":
                raise CalledProcessError(2, "compose up")
        elif "port" in command:
            assert capture and command[-3:] == ["port", "db", "5432"]
            phases.append("port")
            return "127.0.0.1:45123"
        elif "exec" in command:
            assert command[-1].startswith("CREATE DATABASE chat_demo_migration_test OWNER chat_demo_app")
            phases.append("database")
        else:
            assert command[-2:] == ["down", "--volumes"]
            phases.append("cleanup")
            if failure == "cleanup":
                raise CalledProcessError(2, "compose down")
        return ""

    def check(_label: str, command: Sequence[str], env: Mapping[str, str]) -> bool:
        assert tuple(command[-1:]) == runner.DATABASE_SUITES
        if env["RUN_POSTGRES_TESTS"] == "1":
            assert env["SERVER_DATABASE_URL"].endswith("@127.0.0.1:45123/chat_demo")
            assert env["SERVER_MIGRATION_TEST_URL"].endswith("@127.0.0.1:45123/chat_demo_migration_test")
            phases.append("test")
        else:
            phases.append("fallback")
        return failure != "test"

    monkeypatch.setattr(runner, "compose", compose)
    monkeypatch.setattr(runner, "check", check)
    assert runner.run_database_suites({
        "COMPOSE_PROJECT_NAME": "developer-deployment", "CHAT_APP_PASSWORD": "developer-password", "RUN_POSTGRES_TESTS": "0",
    }) == (failure is None)
    assert len(set(project_names)) == 1
    assert all(not path.exists() for path in temp_paths)
    assert phases == (["startup", "cleanup", "fallback"] if failure == "startup"
                      else ["startup", "port", "database", "test", "cleanup"])


def test_missing_docker_reports_required_live_suites_blocked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    def compose(command: Sequence[str], _env: Mapping[str, str]) -> str:
        assert list(command) == ["docker", "compose", "version"]
        raise FileNotFoundError("docker")

    def check(_label: str, command: Sequence[str], env: Mapping[str, str]) -> bool:
        assert tuple(command[-1:]) == runner.DATABASE_SUITES
        assert env["RUN_POSTGRES_TESTS"] == "0"
        return True

    monkeypatch.setattr(runner, "compose", compose)
    monkeypatch.setattr(runner, "check", check)
    assert not runner.run_database_suites({"RUN_POSTGRES_TESTS": "0"})
    error = capsys.readouterr().err
    assert "BLOCKED: Server PostgreSQL tests" in error
    assert "python run_all_tests.py" in error
