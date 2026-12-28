"""The composite action: inputs reach shell only through env, never as ${{ }} inside run scripts."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ACTION = (ROOT / "action.yml").read_text()
AUDIT = (ROOT / "audit" / "action.yml").read_text()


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


@pytest.mark.parametrize(("text", "count"), [(ACTION, 2), (AUDIT, 3)])
def test_no_expression_interpolation_in_shell(text: str, count: int) -> None:
    blocks = _run_blocks(text)
    assert len(blocks) == count
    for b in blocks:
        assert "${{" not in b, b


@pytest.mark.parametrize(("text", "some"), [(ACTION, {"path", "baseline", "stand-ins"}), (AUDIT, {"records", "upload-sarif"})])
def test_every_input_is_used(text: str, some: set[str]) -> None:
    inputs = re.findall(r"^  ([a-z-]+):\n    description:", text.split("outputs:")[0], flags=re.M)
    assert some <= set(inputs)
    for name in inputs:
        assert f"inputs.{name}" in text, name


def test_every_variable_of_the_prove_action_is_read() -> None:
    script = (ROOT / "scripts" / "action" / "prove.sh").read_text()
    for name in re.findall(r"^        ([A-Z_]+): ", ACTION.split("- name: Upload")[0], flags=re.M):
        assert f"${name}" in script or f"${{{name}" in script, name


def test_installs_from_the_action_ref_and_gates_on_exit_code() -> None:
    assert '"$ACTION_PATH/.."' in AUDIT
    for text in (ACTION, AUDIT):
        assert 'exit "$RC"' in text
        assert "github/codeql-action/upload-sarif@" in text
        assert "hashFiles(inputs.sarif)" in text


def test_ci_self_tests_the_actions() -> None:
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "uses: ./\n" in ci and "uses: ./audit\n" in ci
    assert "a2a-v1-escalating" in ci and "a2a-v1-clean" in ci and "examples/support_desk" in ci


def _github(monkeypatch, tmp_path, doc, code="1"):
    spec = importlib.util.spec_from_file_location("action_github", ROOT / "scripts" / "action" / "github.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report, summary, output = tmp_path / "r.json", tmp_path / "summary", tmp_path / "output"
    if doc is not None:
        report.write_text(json.dumps(doc))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    assert module.main(str(report), code, "medium") == 0
    return summary.read_text(), output.read_text()


def test_findings_become_annotations_and_text_cannot_break_out(monkeypatch, tmp_path, capsys) -> None:
    found = {"rule": "HSP004", "severity": "high", "path": ["a", "b"], "tool": "x|y\n::add-mask::1", "detail": "100% <b>", "at": "src/a,b.py",
             "line": 7, "known": False}
    doc = {"runs": [{"agent": "app.py:a", "findings": [found, {**found, "known": True}]}, {"agent": "app.py:c", "error": "No module named x"}]}
    summary, output = _github(monkeypatch, tmp_path, doc)
    out = capsys.readouterr().out.splitlines()
    assert "::error file=src/a%2Cb.py,line=7,title=HSP004 high::a -> b -> x|y%0A::add-mask::1: 100%25 <b>" in out
    assert not any(x.startswith("::add-mask") for x in out)
    assert any(x.startswith("::warning") and "No module named x" in x for x in out)
    assert "exit-code=1\nfindings=1\n" in output
    assert "x\\|y?::add-mask::1" in summary and "&lt;b>" in summary


def test_a_run_without_a_report_is_not_a_finding(monkeypatch, tmp_path) -> None:
    summary, output = _github(monkeypatch, tmp_path, None)
    assert "exit-code=4\nfindings=0\n" in output and "Did not run" in summary


def test_the_report_of_a_single_agent_is_read_too(monkeypatch, tmp_path) -> None:
    summary, output = _github(monkeypatch, tmp_path, {"agent": "app.py:a", "runs": 4, "findings": []}, "0")
    assert "exit-code=0\nfindings=0\n" in output and "1 of 1 root agents ran" in summary
