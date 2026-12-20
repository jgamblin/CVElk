"""The package version is declared in two places; they must agree."""

import tomllib
from pathlib import Path

from cvelk import __version__

PYPROJECT = Path(__file__).parents[2] / "pyproject.toml"


def test_version_matches_pyproject() -> None:
    """`cvelk --version` reports the version the package is built and released as."""
    with PYPROJECT.open("rb") as f:
        assert __version__ == tomllib.load(f)["project"]["version"]
