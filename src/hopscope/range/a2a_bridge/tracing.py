"""W3C Trace Context for the range's A2A hops, without an OpenTelemetry dependency.

One run is one trace. Each hop's A2A server reads the ``traceparent`` it receives and keeps its
trace-id for the duration of the request (:class:`TraceIngress`); every request the hop then
sends downstream carries a ``traceparent`` with that trace-id and a fresh span-id
(:func:`inject_hook`). The user's call into the first hop starts the trace. The wire then looks
like OpenTelemetry-instrumented traffic, so ``hopscope audit --pair-by trace`` is exercised end
to end.

``traceparent`` is attacker-influenced: a malformed one is ignored, and the hop's own trace (if
any) is kept.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from typing import Any

from hopscope.audit.record import ASGIApp, Receive, Scope, Send, trace_id_of

_trace: ContextVar[str | None] = ContextVar("hopscope_trace_id", default=None)


def run_trace_id(run_id: str) -> str:
    """A stable, non-zero W3C trace-id for a run (records of a rerun pair the same way)."""
    tid = hashlib.sha256(f"hopscope-run:{run_id}".encode()).hexdigest()[:32]
    return tid if tid != "0" * 32 else "0" * 31 + "1"


def traceparent(trace_id: str) -> str:
    span = secrets.token_hex(8)
    while span == "0" * 16:
        span = secrets.token_hex(8)
    return f"00-{trace_id}-{span}-01"


def current_trace_id() -> str | None:
    return _trace.get()


class TraceIngress:
    """ASGI middleware: hold the inbound trace-id while the hop handles the request."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        raw = next((v.decode("latin-1") for k, v in scope.get("headers", []) if k == b"traceparent"), None)
        tid = trace_id_of(raw)
        if tid is None:
            await self.app(scope, receive, send)
            return
        token = _trace.set(tid)
        try:
            await self.app(scope, receive, send)
        finally:
            _trace.reset(token)


def inject_hook(root_trace_id: str) -> Callable[[Any], Awaitable[None]]:
    """``httpx`` request hook: child span of the current hop's trace, else start ``root_trace_id``."""

    async def hook(request: Any) -> None:
        request.headers["traceparent"] = traceparent(_trace.get() or root_trace_id)

    return hook
