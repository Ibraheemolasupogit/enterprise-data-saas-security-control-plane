"""Markdown report generation for standalone Product Security artifacts."""

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape


TEMPLATE_DIR = Path(__file__).parents[1] / "templates"


def generate_product_security_reports(
    report_dir: str | Path,
    context: dict[str, Any],
) -> dict[str, Path]:
    """Generate deterministic Product Security markdown reports."""

    output_dir = Path(report_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    environment = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(default=False),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template_map = {
        "product_security_summary": (
            "product_security_report.md.j2",
            output_dir / "product_security_summary.md",
        ),
        "product_security_risk_register": (
            "product_security_risk_register.md.j2",
            output_dir / "product_security_risk_register.md",
        ),
    }
    paths: dict[str, Path] = {}
    for report_name, (template_name, output_path) in template_map.items():
        rendered = environment.get_template(template_name).render(**context)
        output_path.write_text(rendered.rstrip() + "\n", encoding="utf-8")
        paths[report_name] = output_path
    return paths
