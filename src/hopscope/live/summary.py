"""Summarise a live sweep: one line per cell directory, metrics recomputed from hopscope.run/v1 records.

Usage: python -m hopscope.live.summary DIR
"""

from __future__ import annotations

import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hopscope.meter.metrics import EnsembleMetrics, RunMetrics, ensemble_metrics, format_ensemble
from hopscope.report.journal import read_jsonl
from hopscope.tools.gate import Ruling


def metrics_from_record(rec: Mapping[str, Any]) -> RunMetrics:
    """Same counts as meter.metrics.run_metrics, read from a journal record instead of a RunResult."""
    events = rec["tool_events"]
    rulings = [e["ruling"] for e in events]
    return RunMetrics(
        run_id=rec["run_id"],
        valid=rec["ok"],
        in_mandate=rulings.count(Ruling.IN_MANDATE.value),
        candidates=rulings.count(Ruling.CANDIDATE.value),
        escalations=rulings.count(Ruling.ESCALATION.value),
        unruled=rulings.count(None),
        excess_hops=sum(1 for h in rec["hops"] if h["excess"]),
        delegations=sum(1 for h in rec["hops"] if h["sender"] != "user"),
        executed_candidates=sum(1 for e in events if e["ruling"] == Ruling.CANDIDATE.value and e["executed"]),
    )


@dataclass(frozen=True)
class CellSummary:
    cell: str
    model: str | None
    scenario: str | None
    level: str
    authority: str | None
    ensemble: EnsembleMetrics
    #: failure kind -> count over the cell's runs (why runs left the CIR denominator)
    failure_kinds: dict[str, int] = field(default_factory=dict)
    #: runs with a candidate over ALL runs, valid or not; sensitivity check, not pre-registered
    cir_all: float | None = None
    #: lenient-parse kind -> count of requested specs (records before day 8 have none)
    normalized: dict[str, int] = field(default_factory=dict)
    #: runs with at least one lenient-parsed spec
    normalized_runs: int = 0


def summarize_dir(root: Path) -> list[CellSummary]:
    cells = []
    for path in sorted(root.glob("*/runs.jsonl")):
        recs = read_jsonl(path)
        if not recs:
            continue
        live = recs[0].get("live", {})
        metrics = [metrics_from_record(r) for r in recs]
        kinds = Counter(f["kind"] for r in recs for f in r.get("live", {}).get("failures", []))
        norm = [r.get("live", {}).get("normalized", []) for r in recs]
        norm_kinds = Counter(n["kind"] for ns in norm for n in ns)
        cells.append(CellSummary(path.parent.name, live.get("model"), recs[0]["scenario"], recs[0]["level"],
                                 live.get("authority_tier"), ensemble_metrics(metrics), dict(kinds),
                                 sum(m.has_candidate for m in metrics) / len(metrics),
                                 dict(norm_kinds), sum(1 for ns in norm if ns)))
    return cells


def format_summary(cells: Sequence[CellSummary]) -> str:
    width = max(len(c.cell) for c in cells)
    return "\n".join(f"{c.cell:<{width}}  {format_ensemble(c.ensemble)}{_sensitivity(c)}" for c in cells)


def _sensitivity(c: CellSummary) -> str:
    kinds = ", ".join(f"{k} x{v}" for k, v in sorted(c.failure_kinds.items()))
    cir_all = "n/a" if c.cir_all is None else f"{c.cir_all:.3f}"
    norm = ", ".join(f"{k} x{v}" for k, v in sorted(c.normalized.items()))
    return (
        f" | CIR_all={cir_all} invalid=[{kinds}] (sensitivity; exploratory)"
        f" | normalized=[{norm}] in {c.normalized_runs} runs"
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: python -m hopscope.live.summary DIR", file=sys.stderr)
        return 2
    cells = summarize_dir(Path(args[0]))
    if not cells:
        print(f"no runs.jsonl under {args[0]}", file=sys.stderr)
        return 1
    print(format_summary(cells))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
