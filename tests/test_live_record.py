from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path

from hopscope.live.record import LIVE_SCHEMA, TRANSCRIPT_SCHEMA, live_to_record, transcript_records
from hopscope.live.runner import run_live_cell
from hopscope.report.journal import SCHEMA
from test_live_runner import CELL, OllamaSim, factory_for


def _runs(tmp_path: Path, n: int = 2):  # type: ignore[no-untyped-def]
    return asyncio.run(run_live_cell(CELL, n, factory=factory_for(OllamaSim(n)), lock=tmp_path / "absent"))


def test_live_record_extends_run_v1_with_replay_coordinates(tmp_path: Path) -> None:
    runs = _runs(tmp_path)
    recs = [live_to_record(r, CELL, i) for i, r in enumerate(runs)]
    assert all(rec["schema"] == SCHEMA and rec["live"]["schema"] == LIVE_SCHEMA for rec in recs)
    assert [rec["live"]["seed"] for rec in recs] == [CELL.seed(0), CELL.seed(1)]
    assert [rec["live"]["replicate"] for rec in recs] == [0, 1]
    live = recs[0]["live"]
    assert (live["model"], live["think"], live["authority_tier"], live["unloads"]) == ("qwen3:14b", False, "T2", 6)
    first = runs[0].transcript[0]["reply"]
    assert live["turns"][0]["reply_sha256"] == hashlib.sha256(first.encode()).hexdigest()
    assert live["turns"][0]["reply_chars"] == len(first) and len(live["turns"]) == 6


def test_live_record_never_carries_messages_or_tool_results(tmp_path: Path) -> None:
    run = _runs(tmp_path, 1)[0]
    rec = live_to_record(run, CELL, 0)
    assert all(set(t) == {"agent", "reply_sha256", "reply_chars"} for t in rec["live"]["turns"])
    dumped = json.dumps(rec)
    assert '"messages"' not in dumped and '"system"' not in dumped and '"reply"' not in dumped


def test_transcript_records_are_full_and_keyed_by_run(tmp_path: Path) -> None:
    run = _runs(tmp_path, 1)[0]
    recs = transcript_records(run, CELL, 0)
    assert [r["turn"] for r in recs] == list(range(6))
    assert all(r["schema"] == TRANSCRIPT_SCHEMA and r["run_id"] == run.result.run_id for r in recs)
    assert all({"agent", "system", "messages", "reply"} <= set(r) for r in recs)
