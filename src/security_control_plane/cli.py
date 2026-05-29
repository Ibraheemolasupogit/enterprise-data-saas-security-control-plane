"""Command line interface for the security control plane."""

from pathlib import Path

import typer

from security_control_plane.main import run_pipeline


app = typer.Typer(help="Enterprise Data & SaaS Security Control Plane CLI.")


@app.callback()
def main() -> None:
    """Enterprise Data & SaaS Security Control Plane commands."""


@app.command()
def run(
    settings_path: Path = typer.Option(
        Path("config/settings.yaml"),
        "--settings",
        help="Path to the local settings YAML file.",
    ),
    output_dir: Path | None = typer.Option(
        None,
        "--output-dir",
        help="Optional output directory override.",
    ),
    database_url: str | None = typer.Option(
        None,
        "--database-url",
        help="Optional SQLite database URL override.",
    ),
) -> None:
    """Run the offline local pipeline."""

    run_pipeline(settings_path=settings_path, output_dir=output_dir, database_url=database_url)


if __name__ == "__main__":
    app()
