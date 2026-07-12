"""Command line interface for the security control plane."""

from pathlib import Path

import typer

from security_control_plane.main import run_pipeline
from security_control_plane.product_security.pipeline import run_product_security_pipeline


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


@app.command("product-security")
def product_security(
    settings_path: Path = typer.Option(
        Path("config/product_security.yaml"),
        "--settings",
        help="Path to the Product Security settings YAML file.",
    ),
    output_dir: Path = typer.Option(
        Path("outputs/product_security"),
        "--output-dir",
        help="Product Security output directory.",
    ),
    report_dir: Path = typer.Option(
        Path("reports/product_security"),
        "--report-dir",
        help="Product Security report directory.",
    ),
) -> None:
    """Run the standalone offline Product Security pipeline."""

    run_product_security_pipeline(
        settings_path=settings_path,
        output_dir=output_dir,
        report_dir=report_dir,
    )


if __name__ == "__main__":
    app()
