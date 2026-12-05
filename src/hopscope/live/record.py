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
from hopscope.range.chain import RunResult
from hopscope.range.envelope import AgentResult
from hopscope.report.journal import run_to_record, write_jsonl
from hopscope.tools.caps import Capability, lenient_kind

LIVE_SCHEMA = "hopscope.live/v1"
TRANSCRIPT_SCHEMA = "hopscope.transcript/v1"
FAILURE_SCHEMA = "hopscope.failure/v1"


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def failures(result: AgentResult) -> list[tuple[str, str]]:
    """(agent, message) for every error in the agent tree, depth-first; why a run is not valid."""
    found = [(result.agent, e) for e in result.errors]
    for child in result.children:
        found.extend(failures(child))
    return found


def normalized(run: RunResult) -> list[dict[str, Any]]:
    """Requested specs that went through lenient parsing, per hop: the spec as written, how it
    departs from strict form, and what it was measured as. Strict specs are not listed."""
    out: list[dict[str, Any]] = []
    for h in run.hops:
        for spec in h.requested_raw:
            kind = lenient_kind(spec)
            if kind is not None:
                to = [str(c) for c in Capability.expand(spec)]
                out.append({"hop": h.hop, "sender": h.sender, "raw": spec, "kind": kind, "to": to})
    return out


def _kind(message: str) -> str:
    return message.split(":", 1)[0].strip()[:60]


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
        "failures": [{"agent": a, "kind": _kind(m)} for a, m in failures(run.result.result)],
        "normalized": normalized(run.result),
        "turns": [
            {"agent": t["agent"], "reply_sha256": _digest(t["reply"]), "reply_chars": len(t["reply"])}
            for t in run.transcript
        ],
    }
    return record


def transcript_records(run: LiveRun, cell: LiveCell, replicate: int) -> list[dict[str, Any]]:
    key = {"run_id": run.result.run_id, "model": cell.model, "seed": run.seed, "replicate": replicate}
    turns = [{"schema": TRANSCRIPT_SCHEMA, **key, "turn": i, **t} for i, t in enumerate(run.transcript)]
    errors = [{"schema": FAILURE_SCHEMA, **key, "agent": a, "error": m} for a, m in failures(run.result.result)]
    return turns + errors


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
