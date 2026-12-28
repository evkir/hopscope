"""Read A2A and MCP out of traffic that is passing through. Nothing here touches the traffic."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from typing import Any

from hopscope.audit.wire import SEND_METHODS
from hopscope.reach.effect import from_description, from_name
from hopscope.reach.events import EventWriter

log = logging.getLogger(__name__)

GET_METHODS = frozenset({"GetTask", "tasks/get"})
#: States in which the called agent is not working on the task any more.
IDLE_STATES = frozenset({"completed", "failed", "canceled", "cancelled", "rejected", "input-required", "auth-required"})
CREDENTIAL_HEADERS = ("authorization", "x-api-key", "api-key", "x-goog-api-key", "cookie")
MAX_JSON = 8 << 20


def state_of(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    return raw.lower().removeprefix("task_state_").replace("_", "-")[:32]


def task_state(result: object) -> tuple[str | None, str | None]:
    """(task id, state) in a send/get result or stream event, A2A v0.3 or v1.0."""
    if not isinstance(result, dict):
        return None, None
    for key in ("task", "statusUpdate", "artifactUpdate"):
        if isinstance(result.get(key), dict):
            result = result[key]
            break
    task = result.get("taskId") or (result.get("id") if "status" in result else None)
    status = result.get("status")
    state = state_of(status.get("state")) if isinstance(status, dict) else None
    return (task if isinstance(task, str) else None), state


def messages(raw: bytes) -> list[dict[str, Any]]:
    """JSON-RPC objects in a body (single or batch); [] if it is anything else."""
    if not raw or len(raw) > MAX_JSON:
        return []
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        return []
    return [m for m in (doc if isinstance(doc, list) else [doc]) if isinstance(m, dict)]


class McpSession:
    """Pairs ``tools/list`` and ``tools/call`` requests with their results on one MCP session."""

    def __init__(self, writer: EventWriter, server: str, auth: dict[str, str] | None = None) -> None:
        self.writer, self.server, self.auth = writer, server, auth
        self._pending: dict[str, tuple[str, dict[str, Any], float, dict[str, str] | None]] = {}

    def request(self, msg: dict[str, Any], auth: dict[str, str] | None = None) -> bool:
        method = msg.get("method")
        if method not in ("tools/list", "tools/call") or "id" not in msg:
            return False
        params = msg.get("params")
        self._pending[repr(msg["id"])] = (method, params if isinstance(params, dict) else {}, time.time(),
                                          auth or self.auth)
        return True

    def response(self, msg: dict[str, Any]) -> bool:
        if "method" in msg or "id" not in msg:
            return False
        got = self._pending.pop(repr(msg["id"]), None)
        if got is None:
            return False
        method, params, t0, auth = got
        result = msg.get("result")
        if method == "tools/list":
            if isinstance(result, dict) and isinstance(result.get("tools"), list):
                self.writer.write("tools", server=self.server, tools=[_tool(t) for t in result["tools"]
                                                                      if isinstance(t, dict) and isinstance(t.get("name"), str)])
            return True
        self._call(params, t0, auth, ok=isinstance(result, dict) and not result.get("isError"))
        return True

    def _call(self, params: dict[str, Any], t0: float, auth: dict[str, str] | None, *, ok: bool | None) -> None:
        name, args = params.get("name"), params.get("arguments")
        if isinstance(name, str):
            self.writer.write("call", server=self.server, tool=name[:256], t0=t0, t1=time.time(), ok=ok, auth=auth,
                              args=sorted(str(k)[:64] for k in args)[:32] if isinstance(args, dict) else [])

    def close(self) -> None:
        """A call whose answer was never seen still happened: record it with an unknown outcome."""
        for method, params, t0, auth in self._pending.values():
            if method == "tools/call":
                self._call(params, t0, auth, ok=None)
        self._pending.clear()


def _tool(t: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"name": t["name"][:256]}
    hints = t.get("annotations")
    if isinstance(hints, dict):
        out |= {k: hints[k] for k in ("readOnlyHint", "destructiveHint") if isinstance(hints.get(k), bool)}
    if from_name(t["name"]) != "exec" and (effect := from_description(t.get("description"))) != "unknown":
        out["effect"] = effect
    return out


class SseParser:
    """Incremental ``text/event-stream`` parser; calls ``on_event(event, data)``."""

    def __init__(self, on_event: Callable[[str, bytes], None]) -> None:
        self._on, self._buf, self._event, self._data, self._size = on_event, b"", "message", [], 0  # type: ignore[var-annotated]

    def feed(self, chunk: bytes) -> None:
        self._buf += chunk
        while (i := self._buf.find(b"\n")) >= 0:
            line, self._buf = self._buf[:i].rstrip(b"\r"), self._buf[i + 1:]
            if not line:
                if self._data:
                    self._on(self._event, b"\n".join(self._data))
                self._event, self._data, self._size = "message", [], 0
            elif line.startswith(b"data:"):
                self._size += len(line)
                if self._size <= MAX_JSON:
                    self._data.append(line[5:].removeprefix(b" "))
            elif line.startswith(b"event:"):
                self._event = line[6:].strip().decode("latin-1")
        if len(self._buf) > MAX_JSON:
            self._buf = b""


__all__ = ["CREDENTIAL_HEADERS", "GET_METHODS", "IDLE_STATES", "SEND_METHODS", "McpSession", "SseParser",
           "messages", "state_of", "task_state"]
