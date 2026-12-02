"""S-9 — package metadata and documentation match the shipped Sagaward posture."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
DESCRIPTION = (
    "Local-only, evidence-gated security research platform where agents propose "
    "and the harness disposes."
)


def _pyproject() -> dict[str, object]:
    return tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_pyproject_declares_sagaward_version_and_description() -> None:
    project = _pyproject()["project"]
    assert isinstance(project, dict)
    assert project["name"] == "sagaward"
    assert project["version"] == "0.1.0"
    assert project["description"] == DESCRIPTION


def test_changelog_records_the_0_1_0_entry() -> None:
    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## Sagaward 0.1.0" in changelog
    assert DESCRIPTION in changelog
    assert "source-local" in changelog
    assert "uv sync --locked" in changelog


def test_configuration_docs_match_runtime() -> None:
    docs = (REPO_ROOT / "docs/advanced/configuration.mdx").read_text(encoding="utf-8")
    assert not re.search(r"PostHog|Scarf", docs)
    assert "local-only" in docs
    assert "TRACELOOP_BASE_URL" in docs
    assert 'default="sagaward-sandbox:latest"' in docs


def test_image_default_is_aligned_across_surfaces() -> None:
    settings = (REPO_ROOT / "sagaward/config/settings.py").read_text(encoding="utf-8")
    installer = (REPO_ROOT / "scripts/install.sh").read_text(encoding="utf-8")
    docs = (REPO_ROOT / "docs/advanced/configuration.mdx").read_text(encoding="utf-8")
    assert 'default="sagaward-sandbox:latest"' in settings
    assert 'DEFAULT_IMAGE="sagaward-sandbox:latest"' in installer
    assert 'default="sagaward-sandbox:latest"' in docs


def test_uv_lock_matches_the_project_version() -> None:
    lock = (REPO_ROOT / "uv.lock").read_text(encoding="utf-8")
    match = re.search(r'\[\[package\]\]\nname = "sagaward"\nversion = "([^"]+)"', lock)
    assert match is not None
    assert match.group(1) == "0.1.0"
