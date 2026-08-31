from pathlib import Path
import tomllib


ROOT = Path(__file__).resolve().parents[1]


def test_fleet_image_bakes_exact_ddgs_dependency() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["optional-dependencies"]["ddgs"] == ["ddgs==9.15.0"]

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    sync_line = next(line for line in dockerfile.splitlines() if line.startswith("RUN uv sync"))
    assert "--frozen" in sync_line
    assert "--extra ddgs" in sync_line
