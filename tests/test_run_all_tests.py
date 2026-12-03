from collections.abc import Mapping, Sequence
from pathlib import Path
from subprocess import CalledProcessError

import pytest

import run_all_tests as runner


def test_main_selects_all_suites_and_propagates_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    commands: list[tuple[Path, tuple[str, ...]]] = []

    def check(label: str, command: Sequence[str], env: Mapping[str, str], *, cwd: Path = runner.ROOT) -> bool:
        commands.append((cwd, tuple(command)))
        assert env["RUN_POSTGRES_TESTS"] == "0"
        assert "SERVER_DATABASE_URL" not in env
        return label != "Inspector frontend tests"

    def database_suites(env: Mapping[str, str]) -> bool:
        return check("PostgreSQL tests", [*runner.PYTEST, "Server/tests", "Inspector/backend/tests"], env)

    monkeypatch.setenv("SERVER_DATABASE_URL", "developer-db")
    monkeypatch.setattr(runner, "check", check)
    monkeypatch.setattr(runner, "run_database_suites", database_suites)
    assert runner.main() == 1
    assert commands == [
        (runner.ROOT, (*runner.PYTEST, "tests", "Client/tests", "Security/tests")),
        (runner.ROOT, (*runner.PYTEST, "Server/tests", "Inspector/backend/tests")),
        (runner.FRONTEND, ("npm", "test")),
        (runner.FRONTEND, ("npm", "run", "build")),
        (runner.ROOT, (runner.PYTEST[0], "-m", "basedpyright", ".")),
    ]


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
        assert project.startswith("6200-tests-") and project != "developer-demo"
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
        assert tuple(command[-2:]) == runner.DATABASE_SUITES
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
        "COMPOSE_PROJECT_NAME": "developer-demo", "CHAT_APP_PASSWORD": "developer-password", "RUN_POSTGRES_TESTS": "0",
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
        assert tuple(command[-2:]) == runner.DATABASE_SUITES
        assert env["RUN_POSTGRES_TESTS"] == "0"
        return True

    monkeypatch.setattr(runner, "compose", compose)
    monkeypatch.setattr(runner, "check", check)
    assert not runner.run_database_suites({"RUN_POSTGRES_TESTS": "0"})
    error = capsys.readouterr().err
    assert "BLOCKED: Server and Inspector PostgreSQL tests" in error
    assert "python run_all_tests.py" in error
