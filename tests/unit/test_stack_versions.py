"""The Elastic Stack version must match everywhere it is pinned."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
PINNED_IN = [
    ROOT / "docker" / "docker-compose.yml",
    ROOT / "docker" / "docker-compose.dev.yml",
    ROOT / ".github" / "workflows" / "ci.yml",
]
IMAGE = re.compile(r"docker\.elastic\.co/(?:elasticsearch|kibana)/(?:elasticsearch|kibana):(\S+)")


@pytest.mark.parametrize("path", PINNED_IN, ids=lambda path: path.name)
def test_elastic_images_use_one_version(path: Path) -> None:
    """Compose files and the CI integration job run the same Elasticsearch and Kibana."""
    reference = set(IMAGE.findall((ROOT / "docker" / "docker-compose.yml").read_text()))
    versions = IMAGE.findall(path.read_text())

    assert len(reference) == 1
    assert versions, f"No Elastic images found in {path}"
    assert set(versions) == reference
