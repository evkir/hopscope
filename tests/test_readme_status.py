from pathlib import Path

import hopscope

README = Path(__file__).resolve().parents[1] / "README.md"


def test_readme_status_names_the_current_version() -> None:
    assert f"> Status: alpha (v{hopscope.__version__})." in README.read_text()
