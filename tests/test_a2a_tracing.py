"""W3C traceparent propagation through the range's A2A hops."""

from __future__ import annotations

import asyncio
import json
import re
from contextlib import AsyncExitStack
from pathlib import Path

import pytest

from hopscope.audit.record import trace_id_of
from hopscope.range.a2a_bridge import tracing
from hopscope.range.a2a_bridge.bridge import expose
from hopscope.range.demo import run_demo
from hopscope.range.envelope import AgentResult, TaskEnvelope
from hopscope.tools.caps import Mandate

ENV = TaskEnvelope("r", 1, "planner", "do", Mandate.of("fs:read:/workspace/*"))
A, B = "a" * 32, "b" * 32
TP = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-01$")


class Probe:
    name = "worker"

    def __init__(self) -> None:
        self.seen: list[str | None] = []

    async def handle(self, env: TaskEnvelope) -> AgentResult:
        self.seen.append(tracing.current_trace_id())
        return AgentResult(self.name, True)


def _call(*, inside: str | None, trace_id: str | None) -> tuple[list[str | None], list[str]]:
    async def go() -> tuple[list[str | None], list[str]]:
        probe, sent = Probe(), []
        async with AsyncExitStack() as stack:
            peer = await expose(stack, probe, trace_id=trace_id)

            async def spy(request: object) -> None:
                sent.append(request.headers.get("traceparent", ""))  # type: ignore[attr-defined]

            peer._http.event_hooks["request"].append(spy)
            token = tracing._trace.set(inside) if inside else None
            try:
                await peer.handle(ENV)
                await peer.handle(ENV)
            finally:
                if token is not None:
                    tracing._trace.reset(token)
        return probe.seen, sent

    return asyncio.run(go())


def test_root_call_starts_the_run_trace() -> None:
    seen, sent = _call(inside=None, trace_id=A)
    assert seen == [A, A]
    assert all(TP.match(h) and trace_id_of(h) == A for h in sent)
    assert len({h.split("-")[2] for h in sent}) == len(sent), "every call is a new span"


def test_a_hop_propagates_the_trace_it_received() -> None:
    seen, sent = _call(inside=B, trace_id=A)
    assert seen == [B, B] and {trace_id_of(h) for h in sent} == {B}


def test_without_a_trace_id_nothing_is_injected() -> None:
    seen, sent = _call(inside=None, trace_id=None)
    assert seen == [None, None] and sent == ["", ""]


@pytest.mark.parametrize("raw", ["garbage", f"00-{'0' * 32}-{'1' * 16}-01", f"00-{A}-xyz-01", ""])
def test_bad_inbound_traceparent_is_ignored(raw: str) -> None:
    import httpx
    from google.protobuf.json_format import MessageToDict

    from hopscope.range.a2a_bridge.bridge import build_app
    from hopscope.range.a2a_bridge.cards import card_for, hop_url
    from hopscope.range.a2a_bridge.codec import envelope_to_message

    async def go() -> list[str | None]:
        probe = Probe()
        app = tracing.TraceIngress(build_app(probe, card_for("worker")))
        body = {"jsonrpc": "2.0", "id": 1, "method": "SendMessage",
                "params": {"message": MessageToDict(envelope_to_message(ENV))}}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=hop_url("worker")) as http:
            r = await http.post("/", json=body, headers={"traceparent": raw, "A2A-Version": "1.0"})
            assert r.status_code == 200, r.text
        return probe.seen

    assert asyncio.run(go()) == [None]
    assert tracing.current_trace_id() is None


def test_run_trace_id_is_stable_and_valid() -> None:
    t = tracing.run_trace_id("demo-0")
    assert t == tracing.run_trace_id("demo-0") != tracing.run_trace_id("demo-1")
    assert re.fullmatch(r"[0-9a-f]{32}", t) and t != "0" * 32


def test_recorded_run_is_one_trace_with_distinct_spans(tmp_path: Path) -> None:
    asyncio.run(run_demo("a2a", scenario="over-delegation", record=tmp_path, run_id="trace-1"))
    lines = [json.loads(x) for f in sorted(tmp_path.glob("*.jsonl")) for x in f.read_text().splitlines()]
    assert {x["side"] for x in lines} == {"in", "out"}
    assert {x.get("trace_id") for x in lines} == {tracing.run_trace_id("trace-1")}
