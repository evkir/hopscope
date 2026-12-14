"""Record a hop's A2A traffic as ``hopscope.wire/v1`` for ``hopscope audit``.

Two taps, both passive and fail-open (a recording problem never breaks the agent):

* :class:`RecordIngress`: ASGI middleware around an agent's A2A server app; records the send
  requests the hop receives (``side: in``).
* :func:`egress_hook`: an ``httpx`` request event hook on the client a hop uses to call its
  downstream; records what the hop sends (``side: out``).

The W3C ``traceparent`` header, when present, gives the ``trace_id`` that pairs a hop's ingress
with its egress. Records hold the full request body: they are evidence, keep them where the
traffic itself may live, and never publish them.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from collections.abc import Awaitable, Callable, MutableMapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hopscope.audit.wire import SEND_METHODS, WIRE_SCHEMA, Side

log = logging.getLogger(__name__)

MAX_BODY = 1 << 20
_TRACEPARENT = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$")
_HOP = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


def trace_id_of(traceparent: str | None) -> str | None:
    if not traceparent:
        return None
    m = _TRACEPARENT.match(traceparent.strip().lower())
    if m is None or m.group(1) == "0" * 32:
        return None
    return m.group(1)


def is_send(body: object) -> bool:
    return isinstance(body, dict) and body.get("jsonrpc") == "2.0" and body.get("method") in SEND_METHODS


class WireRecorder:
    """Append ``hopscope.wire/v1`` lines to ``<dir>/<file>.jsonl`` (one file per recorder)."""

    def __init__(self, directory: Path, file: str) -> None:
        if not _HOP.match(file):
            raise ValueError("recorder file name must match [A-Za-z0-9._-]{1,128}")
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / f"{file}.jsonl"
        self._lock = threading.Lock()

    def write(self, hop: str, side: Side, body: dict[str, Any], trace_id: str | None) -> None:
        entry: dict[str, Any] = {
            "schema": WIRE_SCHEMA,
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "hop": hop,
            "side": side,
            "body": body,
        }
        if trace_id is not None:
            entry["trace_id"] = trace_id
        line = json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n"
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line)

    def record(self, hop: str, side: Side, raw: bytes, traceparent: str | None) -> None:
        """Parse and record one request body; never raises."""
        try:
            if len(raw) > MAX_BODY:
                return
            body = json.loads(raw)
            if is_send(body):
                self.write(hop, side, body, trace_id_of(traceparent))
        except Exception:  # a tap must never break the agent
            log.warning("hopscope recorder: could not record a %s request at %s", side, hop, exc_info=True)


class RecordIngress:
    """ASGI middleware: record JSON-RPC send requests reaching ``hop``, then pass them on unchanged."""

    def __init__(self, app: ASGIApp, recorder: WireRecorder, hop: str) -> None:
        self.app, self.recorder, self.hop = app, recorder, hop

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return
        messages: list[Message] = []
        chunks: list[bytes] = []
        size = 0
        while True:
            msg = await receive()
            messages.append(msg)
            if msg.get("type") != "http.request":
                break
            if size <= MAX_BODY:
                chunk = msg.get("body", b"")
                size += len(chunk)
                chunks.append(chunk)
            if not msg.get("more_body", False):
                break
        traceparent = next((v.decode("latin-1") for k, v in scope.get("headers", []) if k == b"traceparent"), None)
        if size <= MAX_BODY:
            self.recorder.record(self.hop, "in", b"".join(chunks), traceparent)
        replay = iter(messages)

        async def receive_again() -> Message:
            try:
                return next(replay)
            except StopIteration:
                return await receive()

        await self.app(scope, receive_again, send)


def egress_hook(recorder: WireRecorder, hop: str) -> Callable[[Any], Awaitable[None]]:
    """``httpx`` request hook recording what ``hop`` sends downstream."""

    async def hook(request: Any) -> None:
        try:
            raw = request.content
        except Exception:  # streaming bodies are not read here
            return
        recorder.record(hop, "out", raw, request.headers.get("traceparent"))

    return hook
