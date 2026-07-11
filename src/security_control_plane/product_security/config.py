"""Configuration helpers for offline Product Security sources."""

from pathlib import Path
from typing import Any

from security_control_plane.utils.config_loader import load_yaml_config


DEFAULT_PRODUCT_SECURITY_CONFIG = Path("config/product_security.yaml")


def load_product_security_config(
    config_path: str | Path = DEFAULT_PRODUCT_SECURITY_CONFIG,
) -> dict[str, Any]:
    """Load product-security configuration from YAML."""

    return load_yaml_config(config_path)


def get_product_security_sources(
    config_path: str | Path = DEFAULT_PRODUCT_SECURITY_CONFIG,
) -> list[dict[str, Any]]:
    """Return configured offline product-security sources."""

    config = load_product_security_config(config_path)
    sources = config.get("offline_sources", [])
    if not isinstance(sources, list):
        raise ValueError("product_security.yaml offline_sources must be a list")
    return sources

