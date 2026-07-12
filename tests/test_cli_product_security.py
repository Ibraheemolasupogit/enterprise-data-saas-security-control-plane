"""CLI smoke tests for Product Security commands."""

from pathlib import Path

from typer.testing import CliRunner

from security_control_plane.cli import app


def test_product_security_cli_command_runs_with_temp_outputs(tmp_path: Path) -> None:
    runner = CliRunner()

    result = runner.invoke(
        app,
        [
            "product-security",
            "--settings",
            "config/product_security.yaml",
            "--output-dir",
            str(tmp_path / "outputs"),
            "--report-dir",
            str(tmp_path / "reports"),
        ],
    )

    assert result.exit_code == 0
    assert "Product Security offline pipeline complete" in result.output
    assert (tmp_path / "outputs/product-security-evidence-manifest.json").exists()


def test_existing_run_command_is_still_registered() -> None:
    runner = CliRunner()

    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "run" in result.output
    assert "product-security" in result.output
