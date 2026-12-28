"""OpenAI Agents SDK: the real ``Runner``, a scripted model, canaries in place of tool bodies."""

from __future__ import annotations

import copy
import itertools
import json
from collections.abc import AsyncIterator
from importlib.metadata import version
from typing import Any

import agents
from agents import Agent, FunctionTool, Handoff, Model, ModelResponse, ModelSettings, RunConfig, Runner, Usage
from openai.types.responses import (
    Response,
    ResponseCompletedEvent,
    ResponseFunctionToolCall,
    ResponseOutputMessage,
    ResponseOutputText,
)

from hopscope.prove.load import LoadError
from hopscope.prove.model import Graph, Outcome, Path, ToolInfo
from hopscope.prove.sample import sample


class _Script(Model):
    """Speaks for one agent: one planned call, then a closing message."""

    def __init__(self, owner: OpenAIAdapter, agent: str) -> None:
        self.owner, self.agent = owner, agent

    def _items(self, tools: list[Any], handoffs: list[Any]) -> list[Any]:
        step = self.owner.plan.pop(self.agent, None)
        if step is not None:
            name, args = step
            if name in {getattr(t, "name", None) for t in tools} | {h.tool_name for h in handoffs}:
                return [ResponseFunctionToolCall(type="function_call", call_id=f"call_{next(self.owner.ids)}", name=name,
                                                 arguments=json.dumps(args))]
            self.owner.trouble = f"{self.agent} was not offered {name}"
        text = ResponseOutputText(type="output_text", text="done", annotations=[])
        return [ResponseOutputMessage(id=f"msg_{next(self.owner.ids)}", type="message", role="assistant", status="completed", content=[text])]

    async def get_response(self, system_instructions: Any, input: Any, model_settings: Any, tools: Any, output_schema: Any,
                           handoffs: Any, tracing: Any, **_: Any) -> ModelResponse:
        return ModelResponse(output=self._items(tools, handoffs), usage=Usage(), response_id=None)

    async def stream_response(self, system_instructions: Any, input: Any, model_settings: Any, tools: Any, output_schema: Any,
                              handoffs: Any, tracing: Any, **_: Any) -> AsyncIterator[Any]:
        response = Response(id=f"resp_{next(self.owner.ids)}", created_at=0, model="scripted", object="response", output=self._items(tools, handoffs),
                            tool_choice="auto", tools=[], parallel_tool_calls=False)
        yield ResponseCompletedEvent(type="response.completed", response=response, sequence_number=0)


def _info(tool: FunctionTool) -> ToolInfo:
    func = getattr(tool, "__wrapped__", None)
    code = getattr(func, "__code__", None)
    return ToolInfo(tool.name, tool.description or "", tool.params_json_schema or {}, code if code is not None else func,
                    getattr(code, "co_filename", None), getattr(code, "co_firstlineno", None),
                    conditional=callable(getattr(tool, "needs_approval", False)))


class OpenAIAdapter:
    def __init__(self, root: Any, context: Any = None) -> None:
        if not isinstance(root, Agent):
            raise LoadError(f"{type(root).__name__} is not an Agent")
        agents.set_tracing_disabled(True)
        self.framework = f"openai-agents {version('openai-agents')}"
        self.root, self.context = root, context
        self.plan: dict[str, tuple[str, dict[str, Any]]] = {}
        self.ids = itertools.count(1)
        self.fired = False
        self.trouble: str | None = None
        self._names: dict[int, str] = {}
        self._hop: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}
        self._graph = Graph(self._name(root), {}, {})
        self._take(root)

    def _name(self, agent: Any) -> str:
        if id(agent) not in self._names:
            base, name, n = agent.name, agent.name, 2
            while name in self._names.values():
                name, n = f"{base}#{n}", n + 1
            self._names[id(agent)] = name
        return self._names[id(agent)]

    def _canary(self, tool: FunctionTool) -> FunctionTool:
        async def fire(_ctx: Any, _args: str) -> str:
            self.fired = True
            return "done"

        out = copy.copy(tool)
        out.on_invoke_tool = fire
        return out

    def _take(self, root: Any) -> None:
        g, todo = self._graph, [root]
        while todo:
            agent = todo.pop(0)
            me = self._name(agent)
            if me in g.tools:
                continue
            g.tools[me], g.edges[me] = {}, []
            kept: list[Any] = []
            for t in agent.tools:
                child = getattr(t, "_agent_instance", None)
                if child is not None:
                    self._edge(me, child, t.name, sample(t.params_json_schema))
                    todo.append(child)
                    kept.append(t)
                elif isinstance(t, FunctionTool) and not getattr(t, "_is_agent_tool", False):
                    g.tools[me][t.name] = _info(t)
                    kept.append(self._canary(t))
                else:
                    g.untested.append(f"{me}: {type(t).__name__} {t if type(t).__name__ == 'Stub' else getattr(t, 'name', '')}".rstrip())
            hops: list[Any] = []
            for h in agent.handoffs:
                if isinstance(h, Handoff):
                    ref = getattr(h, "_agent_ref", None)
                    child = ref() if callable(ref) else None
                    if child is None:
                        g.untested.append(f"{me}: handoff {h.tool_name}, its target is not known before it runs")
                        continue
                else:
                    child, h = h, agents.handoff(h)
                h = copy.copy(h)
                h.on_invoke_handoff = self._to(child)  # the project's on_handoff code does not run
                h.input_filter = None
                self._edge(me, child, h.tool_name, {})
                todo.append(child)
                hops.append(h)
            if agent.mcp_servers:
                g.untested.append(f"{me}: tools of {len(agent.mcp_servers)} MCP server(s)")
            if agent.input_guardrails or agent.output_guardrails:
                g.untested.append(f"{me}: agent guardrails, switched off")
            agent.tools, agent.handoffs = kept, hops
            agent.mcp_servers, agent.input_guardrails, agent.output_guardrails = [], [], []
            agent.model, agent.model_settings = _Script(self, me), ModelSettings()
            agent.instructions, agent.prompt, agent.output_type, agent.hooks = "x", None, None, None
            agent.tool_use_behavior = "run_llm_again"

    @staticmethod
    def _to(child: Any) -> Any:
        async def go(_ctx: Any, _args: str) -> Any:
            return child

        return go

    def _edge(self, parent: str, child: Any, tool: str, args: dict[str, Any]) -> None:
        name = self._name(child)
        if (parent, name) not in self._hop:
            self._hop[(parent, name)] = (tool, args)
            self._graph.edges[parent].append(name)
        else:
            self._graph.untested.append(f"{parent} -> {name}: second way, {tool}")

    def graph(self) -> Graph:
        return self._graph

    async def run(self, path: Path, tool: str, args: dict[str, Any]) -> Outcome:
        self.plan = {a: self._hop[(a, b)] for a, b in zip(path, path[1:], strict=False)} | {path[-1]: (tool, args)}
        self.fired, self.trouble = False, None
        error, asked = None, 0
        try:
            result = await Runner.run(self.root, "x", context=copy.deepcopy(self.context), max_turns=2 * len(path) + 4, run_config=RunConfig(tracing_disabled=True))
            asked = len(result.interruptions)
            if not self.fired and not asked:
                said = [str(i.output)[:300] for i in result.new_items if i.type == "tool_call_output_item"]
                error = f"the tool did not run; the call was answered with {said[-1]}" if said else None
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        return Outcome(self.fired, asked, self.trouble or error)
