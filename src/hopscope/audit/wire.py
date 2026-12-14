"""Read recorded hop traffic into observations.

A record is one JSON line seen at a hop's ingress (``in``: what the hop received) or egress
(``out``: what it sent downstream). Two line formats are read:

* ``hopscope.wire/v1``: ``{"schema", "hop", "side", "body", "trace_id"?}``; ``body`` is an A2A
  JSON-RPC request (v1.0 ``SendMessage``/``SendStreamingMessage``, v0.3 ``message/send``/``message/stream``)
  or a legacy task object.
* legacy lab recorder (``labs/dvaa-chain``): ``{"hop": "<name>.in|out", "path": "/tasks/send", "body"}``.

Records are attacker-influenced: sizes are capped, every malformed line is an error with its
``file:line``, and nothing here interprets message text.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

WIRE_SCHEMA = "hopscope.wire/v1"
MAX_FILE_BYTES = 16 << 20
SEND_METHODS = frozenset({"SendMessage", "SendStreamingMessage", "message/send", "message/stream"})
LEGACY_PATH = "/tasks/send"
_TRACE_ID = re.compile(r"^[0-9a-f]{32}$")

Side = Literal["in", "out"]


class WireError(ValueError):
    """A record that cannot be read; the message carries ``file:line``."""


@dataclass(frozen=True, slots=True)
class Observation:
    hop: str
    side: Side
    #: ``jsonrpc`` (payload is the A2A message) or ``legacy`` (payload is the task object).
    protocol: Literal["jsonrpc", "legacy"]
    payload: dict[str, Any]
    trace_id: str | None
    source: str


def _hop_name(raw: object, where: str) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 128 or not raw.isprintable():
        raise WireError(f"{where}: hop must be a printable string of 1-128 chars")
    return raw


def _trace(raw: object, where: str) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not _TRACE_ID.match(raw) or raw == "0" * 32:
        raise WireError(f"{where}: trace_id must be 32 lowercase hex chars (W3C trace-id), not all zeros")
    return raw


def _payload(body: object, where: str) -> tuple[Literal["jsonrpc", "legacy"], dict[str, Any]] | None:
    """The authority-bearing object of a request body, or None if it is not a send."""
    if not isinstance(body, dict):
        raise WireError(f"{where}: body must be a JSON object")
    if "jsonrpc" not in body:
        return "legacy", body
    if body.get("jsonrpc") != "2.0":
        raise WireError(f"{where}: jsonrpc must be '2.0'")
    if body.get("method") not in SEND_METHODS:
        return None
    params = body.get("params")
    message = params.get("message") if isinstance(params, dict) else None
    if not isinstance(message, dict):
        raise WireError(f"{where}: {body.get('method')} without params.message")
    return "jsonrpc", message


def _read_line(entry: object, where: str) -> Observation | None:
    if not isinstance(entry, dict):
        raise WireError(f"{where}: record must be a JSON object")
    if entry.get("schema") == WIRE_SCHEMA:
        hop = _hop_name(entry.get("hop"), where)
        side = entry.get("side")
        if side not in ("in", "out"):
            raise WireError(f"{where}: side must be 'in' or 'out'")
        got = _payload(entry.get("body"), where)
        trace_id = _trace(entry.get("trace_id"), where)
    elif "schema" in entry:
        raise WireError(f"{where}: unknown schema {str(entry['schema'])[:64]!r}")
    else:
        if entry.get("path") != LEGACY_PATH:
            return None
        name = _hop_name(entry.get("hop"), where)
        hop, _, side = name.rpartition(".")
        if not hop or side not in ("in", "out"):
            raise WireError(f"{where}: legacy hop must end in .in or .out")
        got = _payload(entry.get("body"), where)
        trace_id = None
    if got is None:
        return None
    protocol, payload = got
    return Observation(hop, side, protocol, payload, trace_id, where)


def read_file(path: Path, *, max_bytes: int = MAX_FILE_BYTES) -> list[Observation]:
    """Observations in one JSONL file; non-send requests (e.g. ``GetTask``) are skipped."""
    size = path.stat().st_size
    if size > max_bytes:
        raise WireError(f"{path.name}: {size} bytes exceeds {max_bytes}")
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WireError(f"{path.name}: not UTF-8") from exc
    out: list[Observation] = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        where = f"{path.name}:{n}"
        try:
            entry = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise WireError(f"{where}: bad json") from exc
        obs = _read_line(entry, where)
        if obs is not None:
            out.append(obs)
    return out


def iter_record_files(paths: Iterable[Path]) -> Iterator[Path]:
    """Expand directories to their ``*.jsonl`` files, sorted; keep explicit files as given."""
    for p in paths:
        if p.is_dir():
            yield from sorted(f for f in p.glob("*.jsonl") if f.is_file())
        elif p.is_file():
            yield p
        else:
            raise WireError(f"{p}: no such file or directory")


def read_records(paths: Iterable[Path], *, max_bytes: int = MAX_FILE_BYTES) -> list[Observation]:
    return [o for f in iter_record_files(paths) for o in read_file(f, max_bytes=max_bytes)]
