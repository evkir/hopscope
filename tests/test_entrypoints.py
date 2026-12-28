"""``hopscope-audit`` for uvx and pre-commit is the same audit as ``hopscope audit``."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from hopscope import __version__
from hopscope.audit import cli as audit_cli
from hopscope.cli import main

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "tests" / "fixtures" / "audit"
HOOKS = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")


def test_console_script_is_declared() -> None:
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    assert scripts["hopscope-audit"] == "hopscope.audit.cli:main"
    assert scripts["hopscope"] == "hopscope.cli:main"


@pytest.mark.parametrize(("records", "rc"), [("a2a-v1-clean", 0), ("a2a-v1-escalating", 1)])
def test_same_result_as_the_subcommand(records: str, rc: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert audit_cli.main([str(AUDIT / records)]) == rc
    alone = capsys.readouterr().out
    assert main(["audit", str(AUDIT / records)]) == rc
    assert capsys.readouterr().out == alone


def test_usage_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        audit_cli.main([])
    assert exc.value.code == 2 and "hopscope-audit" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        audit_cli.main(["--version"])
    assert exc.value.code == 0 and capsys.readouterr().out.strip() == f"hopscope {__version__}"


def test_module_runs() -> None:
    proc = subprocess.run([sys.executable, "-m", "hopscope.audit.cli", str(AUDIT / "a2a-v1-escalating")],
                          capture_output=True, text=True, cwd=ROOT, timeout=120)
    assert proc.returncode == 1 and "edge planner" in proc.stdout


def test_pre_commit_hook_points_at_the_script() -> None:
    hook = dict(re.findall(r"^\s*-?\s*([a-z_]+):\s*(.+?)\s*$", HOOKS, re.M))
    assert hook["id"] == "hopscope-audit" and hook["entry"] == "hopscope-audit"
    assert hook["language"] == "python" and hook["pass_filenames"] == "false"
    assert hook["require_serial"] == "true"
    assert re.search(hook["files"].replace("\\\\", "\\"), "records/planner.jsonl")
    assert HOOKS.count("- id:") == 1


def test_docs_show_uvx_and_pre_commit() -> None:
    doc = (ROOT / "docs" / "audit.md").read_text(encoding="utf-8")
    assert "uvx --from git+https://github.com/evkir/hopscope hopscope-audit" in doc and "id: hopscope-audit" in doc
    assert "rev: main " in doc and "evkir/hopscope/audit@main" in doc  # v0.3.0 was never tagged
