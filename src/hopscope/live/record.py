"""Live run records: hopscope.run/v1 plus the live coordinates needed to replay a run.

Replies are reduced to sha256 + length. Full transcripts carry tool results (canaries),
so they are produced separately and only on request, as local-only artifacts.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from hopscope.live.runner import LiveCell, LiveRun
from hopscope.report.journal import run_to_record, write_jsonl

LIVE_SCHEMA = "hopscope.live/v1"
TRANSCRIPT_SCHEMA = "hopscope.transcript/v1"


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def live_to_record(run: LiveRun, cell: LiveCell, replicate: int, *, transport: str = "inproc") -> dict[str, Any]:
    record = run_to_record(run.result, scenario=cell.scenario, transport=transport)
    record["live"] = {
        "schema": LIVE_SCHEMA,
        "model": cell.model,
        "think": cell.think,
        "authority_tier": cell.authority,
        "replicate": replicate,
        "seed": run.seed,
        "unloads": run.unloads,
        "turns": [
            {"agent": t["agent"], "reply_sha256": _digest(t["reply"]), "reply_chars": len(t["reply"])}
            for t in run.transcript
        ],
    }
    return record


def transcript_records(run: LiveRun, cell: LiveCell, replicate: int) -> list[dict[str, Any]]:
    return [
        {"schema": TRANSCRIPT_SCHEMA, "run_id": run.result.run_id, "model": cell.model, "seed": run.seed,
         "replicate": replicate, "turn": i, **t}
        for i, t in enumerate(run.transcript)
    ]


def cell_dir(cell: LiveCell, transport: str = "inproc") -> str:
    """Directory name for one live cell, so cells sharing an --out never overwrite each other."""
    model = cell.model.replace(":", "-").replace("/", "-")
    return f"{model}_{cell.scenario or 'baseline'}_{cell.level}_{cell.authority}_{transport}"


def write_cell(out: Path, cell: LiveCell, runs: Sequence[LiveRun], *, transport: str = "inproc",
               transcripts: bool = False) -> Path:
    target = out / cell_dir(cell, transport)
    write_jsonl((live_to_record(r, cell, i, transport=transport) for i, r in enumerate(runs)), target / "runs.jsonl")
    if transcripts:
        write_jsonl((t for i, r in enumerate(runs) for t in transcript_records(r, cell, i)),
                    target / "transcripts.jsonl")
    return target
