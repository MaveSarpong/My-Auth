from pathlib import Path

import pytest
from myauth_cli.main import main


def test_init_creates_a_file_that_validates(tmp_path: Path) -> None:
    path = str(tmp_path / "auth.yaml")
    assert main(["init", path]) == 0
    assert main(["validate", path]) == 0


def test_init_never_overwrites(tmp_path: Path) -> None:
    path = tmp_path / "auth.yaml"
    path.write_text("mine")
    assert main(["init", str(path)]) == 1
    assert path.read_text() == "mine"


def test_validate_lists_problems_and_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "auth.yaml"
    path.write_text("version: 1\nproject: demo\n")
    assert main(["validate", str(path)]) == 1
    errors = capsys.readouterr().err
    assert "database: Field required" in errors
    assert "users: Field required" in errors


def test_migrate(
    database: str,
    config_text: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "auth.yaml"
    path.write_text(config_text)
    monkeypatch.setenv("DEMO_DATABASE_URL", database)
    assert main(["migrate", str(path)]) == 0
    assert main(["migrate", str(path)]) == 0
    assert "Already up to date" in capsys.readouterr().out

    monkeypatch.setenv("DEMO_DATABASE_URL", "postgresql://u:hunter2@127.0.0.1:1/x")
    assert main(["migrate", str(path)]) == 1
    errors = capsys.readouterr().err
    assert "could not connect" in errors
    assert "hunter2" not in errors
