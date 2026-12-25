"""The package version is declared in several places; they must agree."""

import re
import tomllib
from pathlib import Path

from cvelk import __version__

ROOT = Path(__file__).parents[2]
PYPROJECT = ROOT / "pyproject.toml"
COMPOSE = ROOT / "docker" / "docker-compose.yml"


def test_version_matches_pyproject() -> None:
    """`cvelk --version` reports the version the package is built and released as."""
    with PYPROJECT.open("rb") as f:
        assert __version__ == tomllib.load(f)["project"]["version"]


def test_compose_runs_this_release() -> None:
    """The secure Compose stack pulls the published image for this major.minor version."""
    tags = re.findall(r"ghcr\.io/jgamblin/cvelk:([\w.-]+)", COMPOSE.read_text())
    major_minor = ".".join(__version__.split(".")[:2])

    assert tags, f"No CVElk image found in {COMPOSE}"
    assert set(tags) == {major_minor}
