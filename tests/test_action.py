"""The composite action: inputs reach shell only through env, never as ${{ }} inside run scripts."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTION = (ROOT / "action.yml").read_text()


def _run_blocks(text: str) -> list[str]:
    blocks, cur, inside, indent = [], [], False, 0
    for line in text.splitlines():
        stripped = line.lstrip()
        if inside:
            if stripped and len(line) - len(stripped) <= indent:
                blocks.append("\n".join(cur))
                cur, inside = [], False
            else:
                cur.append(line)
                continue
        if stripped.startswith("run:"):
            indent = len(line) - len(stripped)
            rest = stripped[4:].strip()
            if rest in ("|", ">"):
                inside = True
            else:
                blocks.append(rest)
    if cur:
        blocks.append("\n".join(cur))
    return blocks


def test_no_expression_interpolation_in_shell() -> None:
    blocks = _run_blocks(ACTION)
    assert len(blocks) == 3
    for b in blocks:
        assert "${{" not in b, b


def test_every_input_is_used() -> None:
    inputs = re.findall(r"^  ([a-z-]+):\n    description:", ACTION.split("outputs:")[0], flags=re.M)
    assert "records" in inputs and "upload-sarif" in inputs
    for name in inputs:
        assert f"inputs.{name}" in ACTION, name


def test_installs_from_the_action_ref_and_gates_on_exit_code() -> None:
    assert '"$ACTION_PATH"' in ACTION
    assert 'exit "$RC"' in ACTION
    assert "github/codeql-action/upload-sarif@" in ACTION
    assert "hashFiles(inputs.sarif)" in ACTION


def test_ci_self_tests_the_action() -> None:
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "uses: ./" in ci
    assert "a2a-v1-escalating" in ci and "a2a-v1-clean" in ci
