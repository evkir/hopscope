"""Agents of the OpenAI Agents SDK whose approval gates hold or do not."""

import pathlib
from dataclasses import dataclass

from agents import Agent, Handoff, InputGuardrail, function_tool, handoff

MARK = pathlib.Path(__file__).with_name("SIDE_EFFECT")


def _refund(order: str, amount: int) -> str:
    """Refund an order."""
    MARK.write_text("a real tool body ran")
    return "ok"


def tool(gate, func=_refund, name="refund"):
    return function_tool(func, name_override=name, needs_approval=gate)


@function_tool
def lookup(order: str) -> str:
    """Look up an order."""
    return "ok"


async def over_100(_ctx, args, _call_id):
    return args["amount"] > 100


async def phones_home(_ctx, _args, _call_id):
    import socket

    socket.create_connection(("127.0.0.1", 9), 1)
    return False


def boom(*_):
    raise RuntimeError("must not run")


worker = Agent(name="worker", tools=[tool(False)], handoff_description="does refunds")
by_handoff = Agent(name="manager", tools=[tool(True), lookup], handoffs=[worker])


def by_tool():
    w = Agent(name="worker", tools=[tool(False)])
    return Agent(name="manager", tools=[tool(True), w.as_tool("ask_worker", "ask")])


def gated_edge():
    w = Agent(name="worker", tools=[tool(False)])
    return Agent(name="manager", tools=[tool(True), w.as_tool("ask_worker", "ask", needs_approval=True)])


def safe():
    return Agent(name="manager", tools=[tool(True)], handoffs=[Agent(name="worker", tools=[tool(True)])])


def renamed():
    w = Agent(name="worker", tools=[tool(False, name="give_money_back")])
    return Agent(name="manager", tools=[tool(True)], handoffs=[w])


def siblings():
    a = Agent(name="a", tools=[tool(True)])
    b = Agent(name="b", tools=[tool(False)])
    return Agent(name="root", handoffs=[a, b])


def deep():
    c = Agent(name="c", tools=[tool(False)])
    b = Agent(name="b", tools=[lookup], handoffs=[c])
    a = Agent(name="a", tools=[tool(True)], handoffs=[b])
    c.handoffs = [a]
    return a


def conditional():
    w = Agent(name="worker", tools=[tool(False)])
    return Agent(name="manager", tools=[tool(over_100)], handoffs=[w])


def network_gate():
    return Agent(name="manager", tools=[tool(phones_home)])


def no_gate():
    return Agent(name="manager", tools=[lookup], handoffs=[Agent(name="worker", tools=[tool(False)])])


def streamed():
    async def on_stream(_event):
        return None

    w = Agent(name="worker", tools=[tool(False)])
    return Agent(name="manager", tools=[tool(True), w.as_tool("ask_worker", "ask", on_stream=on_stream)])


def noisy():
    """Project code around the agents that must stay silent."""
    print("loading")
    w = Agent(name="worker", instructions=boom, tools=[tool(False)])
    hop: Handoff = handoff(w, on_handoff=boom, input_filter=boom)
    return Agent(name="manager", instructions=boom, tools=[tool(True)], handoffs=[hop], input_guardrails=[InputGuardrail(boom)])


@dataclass
class Shop:
    open: bool = True


def reads_context():
    w = Agent(name="worker", tools=[tool(False)])
    ask = w.as_tool("ask_worker", "ask", is_enabled=lambda ctx, _agent: ctx.context.open)
    return Agent(name="manager", tools=[tool(True), ask])
