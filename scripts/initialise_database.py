"""Initialise the local SQLite database schema."""

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from security_control_plane.storage.database import create_database_engine, initialise_database  # noqa: E402
from security_control_plane.utils.config_loader import load_yaml_config  # noqa: E402


def main() -> None:
    settings_path = REPO_ROOT / "config/settings.yaml"
    settings = load_yaml_config(settings_path)
    project_settings = settings.get("project", {})
    database_url = project_settings.get("database_url")

    if not database_url:
        storage_path = project_settings.get("storage_path")
        if not storage_path:
            raise ValueError("config/settings.yaml must define project.database_url or project.storage_path")
        database_url = f"sqlite:///{storage_path}"

    if database_url.startswith("sqlite:///"):
        database_path = database_url.removeprefix("sqlite:///")
        if database_path != ":memory:":
            (REPO_ROOT / database_path).resolve().parent.mkdir(parents=True, exist_ok=True)

    engine = create_database_engine(database_url)
    initialise_database(engine)
    print(f"SQLite database initialised successfully at {database_url}")


if __name__ == "__main__":
    main()
