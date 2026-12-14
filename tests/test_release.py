from __future__ import annotations

import tomllib
from pathlib import Path

from hopscope import __version__

ROOT = Path(__file__).resolve().parents[1]


def test_versions_agree() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__ == "0.2.0"


def test_citation_and_changelog_carry_the_version() -> None:
    citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    assert f"version: {__version__}" in citation and "10.5281/zenodo.23513214" in citation
    assert f"## [{__version__}]" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_release_workflow_is_tokenless_and_attested() -> None:
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert 'tags: ["v*.*.*"]' in wf
    assert 'test "v$version" = "$TAG"' in wf
    assert "pypa/gh-action-pypi-publish@release/v1" in wf and "id-token: write" in wf
    assert "password:" not in wf.split("pypi:")[1].split("image:")[0]
    assert "provenance: mode=max" in wf and "sbom: true" in wf
    assert "linux/amd64,linux/arm64" in wf


def test_release_notes_come_from_the_changelog_section() -> None:
    import subprocess

    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    program = wf.split("awk -v v=\"$VERSION\" '")[1].split("' CHANGELOG.md")[0]
    notes = subprocess.run(["awk", "-v", "v=0.1.0", program, str(ROOT / "CHANGELOG.md")],
                           capture_output=True, text=True, check=True).stdout
    assert notes.strip().startswith("First public release")
    assert "## [" not in notes
