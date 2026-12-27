"""``hopscope.reach/v1``: what a recorder saw one agent do.

One JSON object per line. Events hold metadata only: tool names, argument *names*, task ids and
states, times. Message text, argument values, tool results and credentials are never written; a
credential is kept as an HMAC under a random per-directory salt, enough to see that the same one
was used twice and nothing else.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Any

SCHEMA = "hopscope.reach/v1"
KINDS = frozenset({"agent", "send", "task", "tools", "call", "opaque"})
MAX_FILE_BYTES = 64 << 20
AGENT_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_REQUIRED: dict[str, dict[str, type | tuple[type, ...]]] = {
    "agent": {"serves": list},
    "send": {"to": str, "t0": (int, float), "t1": (int, float)},
    "task": {"to": str, "task": str, "state": str, "t": (int, float)},
    "tools": {"server": str, "tools": list},
    "call": {"server": str, "tool": str, "t0": (int, float), "t1": (int, float)},
    "opaque": {"host": str},
}


class ReachError(ValueError):
    """Events that cannot be read; the message carries ``file:line``."""


def _salt(directory: Path) -> bytes:
    path = directory / ".salt"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        for _ in range(100):
            data = path.read_bytes()
            if len(data) == 32:
                return data
            threading.Event().wait(0.01)
        raise ReachError(f"{path}: not a 32-byte salt") from None
    salt = secrets.token_bytes(32)
    with os.fdopen(fd, "wb") as f:
        f.write(salt)
    return salt


class EventWriter:
    """Append events of one agent. Lines are written with one ``write`` on an ``O_APPEND`` file, so
    the proxy and the stdio taps of the same agent can share a directory."""

    def __init__(self, directory: Path, agent: str) -> None:
        if not AGENT_NAME.match(agent):
            raise ReachError("agent name must match [A-Za-z0-9._-]{1,64}")
        directory.mkdir(parents=True, exist_ok=True)
        self.agent = agent
        self.path = directory / f"{agent}.{os.getpid()}.jsonl"
        self._salt = _salt(directory)
        self._lock = threading.Lock()

    def fingerprint(self, credential: str) -> str:
        return hmac.new(self._salt, credential.encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()[:16]

    def write(self, kind: str, **fields: Any) -> None:
        line = json.dumps({"schema": SCHEMA, "kind": kind, "agent": self.agent, **fields},
                          separators=(",", ":"), sort_keys=True) + "\n"
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode())
            finally:
                os.close(fd)


def _check(entry: object, where: str) -> dict[str, Any]:
    if not isinstance(entry, dict) or entry.get("schema") != SCHEMA:
        raise ReachError(f"{where}: not a {SCHEMA} event")
    kind = entry.get("kind")
    if kind not in KINDS:
        raise ReachError(f"{where}: unknown kind {str(kind)[:32]!r}")
    if not isinstance(entry.get("agent"), str) or not AGENT_NAME.match(entry["agent"]):
        raise ReachError(f"{where}: bad agent name")
    for key, typ in _REQUIRED[kind].items():
        if not isinstance(entry.get(key), typ) or isinstance(entry.get(key), bool):
            raise ReachError(f"{where}: {kind} event needs {key}")
    if kind == "tools" and not all(isinstance(t, dict) and isinstance(t.get("name"), str) for t in entry["tools"]):
        raise ReachError(f"{where}: tools must be objects with a name")
    if kind == "agent" and not all(isinstance(u, str) for u in entry["serves"]):
        raise ReachError(f"{where}: serves must be strings")
    return entry


def read_events(paths: Iterable[Path], *, max_bytes: int = MAX_FILE_BYTES) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in paths:
        if not p.exists():
            raise ReachError(f"{p}: no such file or directory")
        for f in sorted(p.glob("*.jsonl")) if p.is_dir() else [p]:
            if f.stat().st_size > max_bytes:
                raise ReachError(f"{f.name}: larger than {max_bytes} bytes")
            for n, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if not line.strip():
                    continue
                where = f"{f.name}:{n}"
                try:
                    entry = json.loads(line)
                except (json.JSONDecodeError, RecursionError) as exc:
                    raise ReachError(f"{where}: bad json") from exc
                out.append(_check(entry, where))
    return out
