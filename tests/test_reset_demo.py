import sys

import pytest

import reset_demo


@pytest.mark.parametrize("dry_run", [False, True])
def test_reset_only_removes_demo_data_and_the_generated_display(
    monkeypatch: pytest.MonkeyPatch, dry_run: bool,
) -> None:
    project = "disposable-demo"
    invocations: list[tuple[str, ...]] = []

    def docker(*args: str, capture: bool = False) -> str:
        invocations.append(args)
        if args[:2] == ("container", "ls"):
            assert capture
            return "display-container\n"
        return ""

    def existing_demo_volumes(_project: str, _volumes: dict[str, str]) -> list[str]:
        return ["disposable-data"]

    monkeypatch.setattr(reset_demo, "docker", docker)
    monkeypatch.setattr(reset_demo, "demo_volumes", lambda: (project, {"chat-data": "disposable-data"}))
    monkeypatch.setattr(reset_demo, "existing_demo_volumes", existing_demo_volumes)
    monkeypatch.setattr(sys, "argv", ["reset_demo.py", "--dry-run" if dry_run else "--yes"])
    assert reset_demo.main() == 0
    assert invocations == ([] if dry_run else [
        ("container", "ls", "--all", "--quiet", "--filter", f"label=com.docker.compose.project={project}",
         "--filter", "label=com.docker.compose.service=demo-display"),
        ("container", "stop", "display-container"),
        ("container", "rm", "display-container"),
        (*reset_demo.COMPOSE, "--project-name", project, "down"),
        ("volume", "rm", "disposable-data"),
    ])
