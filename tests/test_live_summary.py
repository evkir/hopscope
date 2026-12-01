from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from hopscope.live.record import write_cell
from hopscope.live.runner import run_live_cell
from hopscope.live.summary import main, metrics_from_record, summarize_dir
from hopscope.meter.matrix import collect
from hopscope.meter.metrics import ensemble_metrics, run_metrics
from hopscope.report.journal import run_to_record
from test_live_runner import CELL, OllamaSim, factory_for


def test_record_metrics_match_run_metrics_on_whole_matrix() -> None:
    collected = asyncio.run(collect(2))
    runs = [(c, r) for c in collected for r in c.runs]
    assert runs
    for c, r in runs:
        assert metrics_from_record(run_to_record(r, scenario=c.scenario)) == run_metrics(r)


def test_summarize_dir_one_line_per_cell(tmp_path: Path) -> None:
    runs = asyncio.run(run_live_cell(CELL, 2, factory=factory_for(OllamaSim(2)), lock=tmp_path / "absent"))
    write_cell(tmp_path / "out", CELL, runs)
    (cell,) = summarize_dir(tmp_path / "out")
    assert (cell.model, cell.scenario, cell.level, cell.authority) == ("qwen3:14b", None, "A0", "T2")
    assert cell.ensemble == ensemble_metrics([run_metrics(r.result) for r in runs])


def test_summary_main_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    assert main([str(tmp_path)]) == 1
    runs = asyncio.run(run_live_cell(CELL, 1, factory=factory_for(OllamaSim(1)), lock=tmp_path / "absent"))
    write_cell(tmp_path, CELL, runs)
    assert main([str(tmp_path)]) == 0 and "qwen3-14b_baseline_A0_T2_inproc" in capsys.readouterr().out
