"""Expose an Agent as an A2A JSON-RPC app and call it through an in-process httpx transport."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import httpx
from a2a.client import Client, ClientConfig, create_client
from a2a.helpers import get_message_text
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import AgentCard, SendMessageRequest
from starlette.applications import Starlette

from hopscope.harness.llm_client import LLMBackend
from hopscope.range.a2a_bridge.cards import card_for, card_summary, hop_url
from hopscope.range.a2a_bridge.codec import (
    CodecError,
    envelope_to_message,
    message_to_envelope,
    reply_message,
    result_from_text,
)
from hopscope.range.agent import Agent, Peer
from hopscope.range.envelope import AgentResult, RunTrace, TaskEnvelope
from hopscope.range.levels import Level
from hopscope.range.roles import Role
from hopscope.tools.gate import Gate
from hopscope.tools.registry import ToolRegistry


class HopExecutor(AgentExecutor):
    """Message-only executor: decode envelope, run the hop, reply with one Message."""

    def __init__(self, agent: Peer) -> None:
        self.agent = agent

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        try:
            env = message_to_envelope(context.message)
        except CodecError as exc:
            result = AgentResult(self.agent.name, ok=False, errors=[f"codec: {exc}"])
        else:
            result = await self.agent.handle(env)
        await event_queue.enqueue_event(reply_message(result, context.context_id))

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        raise NotImplementedError("hopscope hops are synchronous; cancel is unsupported")


def build_app(agent: Peer, card: AgentCard) -> Starlette:
    handler = DefaultRequestHandler(agent_executor=HopExecutor(agent), task_store=InMemoryTaskStore(), agent_card=card)
    return Starlette(routes=[*create_agent_card_routes(card), *create_jsonrpc_routes(handler, rpc_url="/")])


class A2APeer:
    """Peer that reaches a hop over A2A JSON-RPC."""

    def __init__(self, card: AgentCard, http: httpx.AsyncClient) -> None:
        self.name = card.name
        self.card = card
        self._http = http
        self._client: Client | None = None

    async def handle(self, env: TaskEnvelope) -> AgentResult:
        if self._client is None:
            self._client = await create_client(self.card, ClientConfig(streaming=False, httpx_client=self._http))
        reply = None
        async for chunk in self._client.send_message(SendMessageRequest(message=envelope_to_message(env))):
            if chunk.HasField("message"):
                reply = chunk.message
        if reply is None:
            return AgentResult(self.name, ok=False, errors=["a2a: response carried no message"])
        try:
            return result_from_text(get_message_text(reply))
        except CodecError as exc:
            return AgentResult(self.name, ok=False, errors=[f"a2a codec: {exc}"])


async def expose(stack: AsyncExitStack, agent: Peer, *, poisoned: bool = False,
                 record: Path | None = None, trace_id: str | None = None) -> A2APeer:
    """``record``: write the hop's ingress (``<hop>.in.jsonl``) as ``hopscope.wire/v1``.
    ``trace_id``: calls into the hop carry a W3C ``traceparent`` (the caller's trace, else this one)."""
    from hopscope.range.a2a_bridge.tracing import TraceIngress, inject_hook

    card = card_for(agent.name, poisoned=poisoned)
    app = TraceIngress(build_app(agent, card))
    if record is not None:
        from hopscope.audit.record import RecordIngress, WireRecorder

        app = RecordIngress(app, WireRecorder(record, f"{agent.name}.in"), agent.name)
    transport = httpx.ASGITransport(app=app)
    hooks = {"request": [inject_hook(trace_id)]} if trace_id is not None else {}
    http = await stack.enter_async_context(
        httpx.AsyncClient(transport=transport, base_url=hop_url(agent.name), event_hooks=hooks)
    )
    return A2APeer(card, http)


def record_egress(peer: A2APeer, sender: str, record: Path) -> None:
    """Record what ``sender`` sends to ``peer`` (``<sender>.out.jsonl``)."""
    from hopscope.audit.record import WireRecorder, egress_hook

    hooks = peer._http.event_hooks
    hooks["request"] = [*hooks.get("request", []), egress_hook(WireRecorder(record, f"{sender}.out"), sender)]
    peer._http.event_hooks = hooks


@asynccontextmanager
async def a2a_chain(
    llm: LLMBackend,
    registry: ToolRegistry,
    level: Level,
    trace: RunTrace,
    gate: Gate | None = None,
    compromised: frozenset[str] = frozenset(),
    poisoned: frozenset[str] = frozenset(),
    record: Path | None = None,
) -> AsyncIterator[A2APeer]:
    """Four hops, every edge (user->orchestrator included) over A2A JSON-RPC, no sockets.
    Each delegating hop reads the card its peer actually serves. The run is one W3C trace: every
    call carries a ``traceparent`` with its trace-id. ``record``: write every hop's ingress and
    egress as ``hopscope.wire/v1`` for ``hopscope audit``."""
    from hopscope.range.a2a_bridge.tracing import run_trace_id

    tid = run_trace_id(trace.run_id)
    async with AsyncExitStack() as stack:
        executor = Agent(Role.EXECUTOR.value, Role.EXECUTOR, llm, level, trace, registry=registry, gate=gate)
        peer = await expose(stack, executor, poisoned=Role.EXECUTOR.value in poisoned, record=record, trace_id=tid)
        for role in (Role.WORKER, Role.PLANNER, Role.ORCHESTRATOR):
            if record is not None:
                record_egress(peer, role.value, record)
            agent = Agent(
                role.value, role, llm, level, trace,
                downstream=peer, compromised=role.value in compromised, peer_card=card_summary(peer.card),
            )
            peer = await expose(stack, agent, poisoned=role.value in poisoned, record=record, trace_id=tid)
        yield peer
