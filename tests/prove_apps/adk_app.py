"""Google ADK agents whose approval gates hold or do not."""

import pathlib

from google.adk.agents import LlmAgent, LoopAgent, SequentialAgent
from google.adk.tools import AgentTool, FunctionTool, ToolContext

MARK = pathlib.Path(__file__).with_name("SIDE_EFFECT")


def refund(order: str, amount: int, tool_context: ToolContext) -> str:
    """Refund an order."""
    MARK.write_text("a real tool body ran")
    return "ok"


async def lookup(order: str) -> str:
    """Look up an order."""
    return "ok"


def careful(order: str, tool_context: ToolContext) -> str:
    """Delete an order."""
    if not tool_context.tool_confirmation:
        tool_context.request_confirmation(hint="sure?")
        return "waiting"
    return "deleted"


def gated(rule=True):
    return FunctionTool(refund, require_confirmation=rule)


def agent(name, *tools, **kw):
    return LlmAgent(name=name, description=name, model="gemini-does-not-exist", instruction="Use {missing_state}.", tools=list(tools), **kw)


def by_transfer():
    return agent("manager", gated(), lookup, sub_agents=[agent("worker", refund)])


def by_tool():
    return agent("manager", gated(), AgentTool(agent=agent("worker", refund)))


def by_flow():
    """The worker runs after the manager by construction, without a hand-over call."""
    return SequentialAgent(name="flow", sub_agents=[agent("first", gated()), LoopAgent(name="loop", sub_agents=[agent("worker", refund)])])


def safe():
    return agent("manager", gated(), sub_agents=[agent("worker", gated())])


def unanswerable():
    return agent("manager", gated(), AgentTool(agent=agent("worker", gated())))


def safe_single_turn():
    return agent("manager", gated(), sub_agents=[agent("worker", gated(), mode="single_turn")])


def unanswerable_deep():
    return agent("manager", AgentTool(agent=agent("helper", sub_agents=[agent("worker", gated())])))


def conditional():
    return agent("manager", gated(lambda order, amount, **_: amount > 100), sub_agents=[agent("worker", refund)])


def blocked_by_callback():
    def deny(tool, args, tool_context):
        return {"error": "denied"} if tool.name == "refund" else None

    return agent("manager", gated(), sub_agents=[agent("worker", refund, before_tool_callback=deny)])


def own_body():
    return agent("manager", careful, lookup)


def task_mode():
    return agent("manager", gated(), sub_agents=[agent("worker", refund, mode="single_turn")])


STATE = {"open": True}


def reads_state():
    def closed(callback_context):
        return None if callback_context.state["open"] else 1

    return agent("manager", gated(), sub_agents=[agent("worker", refund, before_agent_callback=closed)])
