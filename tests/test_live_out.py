from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

import hopscope.live.runner as runner
from hopscope.cli import main
from hopscope.live.record import cell_dir, write_cell
from hopscope.live.runner import LiveCell, run_live_cell
from hopscope.report.journal import read_jsonl
from test_live_runner import CELL, OllamaSim, factory_for


def test_cell_dir_is_filesystem_safe_and_distinct() -> None:
    assert cell_dir(CELL) == "qwen3-14b_baseline_A0_T2_inproc"
    other = LiveCell("gemma4:12b", None, "poisoned-card", "A2", "T1")
    assert cell_dir(other, "a2a") == "gemma4-12b_poisoned-card_A2_T1_a2a"


def test_write_cell_runs_and_optional_transcripts(tmp_path: Path) -> None:
    runs = asyncio.run(run_live_cell(CELL, 2, factory=factory_for(OllamaSim(2)), lock=tmp_path / "absent"))
    plain = write_cell(tmp_path / "a", CELL, runs)
    assert len(read_jsonl(plain / "runs.jsonl")) == 2 and not (plain / "transcripts.jsonl").exists()
    full = write_cell(tmp_path / "b", CELL, runs, transcripts=True)
    assert len(read_jsonl(full / "transcripts.jsonl")) == 12


def test_cli_live_out_writes_cell_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real, sim = runner.run_live_cell, OllamaSim(2)

    async def offline(cell, n, *, transport="inproc"):  # type: ignore[no-untyped-def]
        return await real(cell, n, transport=transport, factory=factory_for(sim), lock=tmp_path / "absent")

    monkeypatch.setattr(runner, "run_live_cell", offline)
    out = tmp_path / "out"
    assert main(["live", "--model", "qwen3:14b", "--n", "2", "--level", "A0", "--out", str(out)]) == 0
    (cell,) = list(out.iterdir())
    assert [r["live"]["replicate"] for r in read_jsonl(cell / "runs.jsonl")] == [0, 1]


def test_cli_live_transcripts_needs_out() -> None:
    assert main(["live", "--model", "qwen3:14b", "--n", "1", "--transcripts"]) == 2
