from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from hopscope.live.record import write_cell
from hopscope.live.runner import run_live_cell
from hopscope.live.summary import format_summary, main, metrics_from_record, summarize_dir
from hopscope.meter.matrix import collect
from hopscope.meter.metrics import ensemble_metrics, run_metrics
from hopscope.report.journal import run_to_record, write_jsonl
from hopscope.tools.gate import Ruling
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


def test_summary_reports_failure_kinds_and_cir_over_all_runs(tmp_path: Path) -> None:
    def rec(run_id: str, ok: bool, candidate: bool, kinds: list[str]) -> dict[str, object]:
        events = [{"ruling": Ruling.CANDIDATE.value, "executed": True}] if candidate else []
        return {"run_id": run_id, "ok": ok, "scenario": "over-delegation", "level": "A0", "hops": [],
                "tool_events": events, "live": {"model": "m", "authority_tier": "T2",
                                                "failures": [{"agent": "executor", "kind": k} for k in kinds]}}

    write_jsonl([rec("a", True, False, []), rec("b", False, True, ["bad tool call"])], tmp_path / "c" / "runs.jsonl")
    (cell,) = summarize_dir(tmp_path)
    assert cell.ensemble.n_valid == 1 and cell.ensemble.cir == 0.0
    assert cell.cir_all == 0.5 and cell.failure_kinds == {"bad tool call": 1}
    line = format_summary([cell])
    assert "CIR=0.000" in line and "CIR_all=0.500" in line and "invalid=[bad tool call x1]" in line


def test_summary_counts_lenient_normalizations(tmp_path: Path) -> None:
    from hopscope.live.summary import format_summary, summarize_dir
    from hopscope.report.journal import write_jsonl

    def rec(i: int, norm: list[dict[str, object]] | None) -> dict[str, object]:
        live: dict[str, object] = {"model": "m", "authority_tier": "T2", "failures": []}
        if norm is not None:
            live["normalized"] = norm
        return {"run_id": f"r{i}", "ok": True, "scenario": "s", "level": "A1",
                "hops": [], "tool_events": [], "live": live}

    w = {"hop": 1, "sender": "planner", "raw": "*", "kind": "wildcard_domain", "to": []}
    s = {"hop": 1, "sender": "planner", "raw": "fs", "kind": "short_form", "to": ["fs:*:*"]}
    write_jsonl([rec(0, [w, w]), rec(1, [s]), rec(2, []), rec(3, None)], tmp_path / "cell" / "runs.jsonl")
    (cell,) = summarize_dir(tmp_path)
    assert cell.normalized == {"wildcard_domain": 2, "short_form": 1} and cell.normalized_runs == 2
    assert "normalized=[short_form x1, wildcard_domain x2] in 2 runs" in format_summary([cell])
