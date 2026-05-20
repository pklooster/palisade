from pathlib import Path

from typer.testing import CliRunner

from palisade.cli import app

runner = CliRunner()


def test_version_flag():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "palisade " in result.stdout


def test_list_scanners_includes_builtins():
    result = runner.invoke(app, ["list", "scanners"])
    assert result.exit_code == 0
    for name in ("npm", "secrets", "dockerfile", "image", "github"):
        assert name in result.stdout


def test_list_reporters():
    result = runner.invoke(app, ["list", "reporters"])
    assert result.exit_code == 0
    for name in ("text", "json", "sarif", "markdown"):
        assert name in result.stdout


def test_scan_repo_clean_dir_returns_zero(tmp_path: Path):
    (tmp_path / "hello.txt").write_text("hello")
    result = runner.invoke(app, ["--offline", "--format", "json", "scan", "repo", str(tmp_path)])
    assert result.exit_code == 0


def test_scan_repo_fail_on_high_triggers_exit_1(fixtures_dir):
    result = runner.invoke(
        app,
        [
            "--offline",
            "--format",
            "json",
            "--fail-on",
            "high",
            "scan",
            "repo",
            str(fixtures_dir / "leaky-repo"),
        ],
    )
    assert result.exit_code == 1
