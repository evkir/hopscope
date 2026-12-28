"""Google ADK: the real runner, a scripted model, canaries in place of tool bodies."""

from __future__ import annotations

import copy
import functools
import types as pytypes
import warnings
from collections.abc import AsyncGenerator, Iterator
from contextlib import contextmanager
from importlib.metadata import version
from typing import Any

from google.adk.agents import BaseAgent, LlmAgent, LoopAgent, RunConfig
from google.adk.agents.context import Context
from google.adk.models import BaseLlm, LlmRequest, LlmResponse
from google.adk.runners import InMemoryRunner
from google.adk.tools import AgentTool, BaseTool, FunctionTool, LongRunningFunctionTool
from google.genai import types
from pydantic import PrivateAttr

from hopscope.prove.load import LoadError
from hopscope.prove.model import Graph, Outcome, Path, ToolInfo
from hopscope.prove.sample import sample
from hopscope.prove.stub import Stub

_TRANSFER = "transfer_to_agent"
_REQUEST = "adk_request_confirmation"
#: Switched off: they look at text or shape the answer. Callbacks before an agent or a tool can block a call and stay on.
_OFF = ("before_model_callback", "after_model_callback", "on_model_error_callback", "after_tool_callback", "on_tool_error_callback",
        "after_agent_callback", "planner", "code_executor", "output_schema", "static_instruction", "generate_content_config")


class _Script(BaseLlm):
    """Speaks for one agent: one planned call, then a closing message."""

    _owner: Any = PrivateAttr()
    _agent: str = PrivateAttr()

    def __init__(self, owner: AdkAdapter, agent: str) -> None:
        super().__init__(model="scripted")
        self._owner, self._agent = owner, agent

    async def generate_content_async(self, llm_request: LlmRequest, stream: bool = False) -> AsyncGenerator[LlmResponse, None]:
        call = self._owner.next_call(self._agent, llm_request.tools_dict)
        part = types.Part(text="done") if call is None else types.Part(function_call=types.FunctionCall(name=call[0], args=call[1]))
        yield LlmResponse(content=types.Content(role="model", parts=[part]))


def _schema(tool: BaseTool) -> dict[str, Any]:
    try:
        decl = tool._get_declaration()
    except Exception:  # an odd signature: the framework will say so when it runs
        return {}
    if decl is None:
        return {}
    raw = getattr(decl, "parameters_json_schema", None)
    if raw is None and decl.parameters is not None:
        raw = decl.parameters.model_dump(exclude_none=True, mode="json")
    return raw if isinstance(raw, dict) else {}


def _mentions(code: object, name: str) -> bool:
    return isinstance(code, pytypes.CodeType) and (name in code.co_names or any(_mentions(c, name) for c in code.co_consts))


class AdkAdapter:
    def __init__(self, root: Any, context: Any = None) -> None:
        if context is not None and not isinstance(context, dict):
            raise LoadError("--context for ADK is the session state: give a dict")
        self.state = context
        self.plugins = list(getattr(root, "plugins", None) or [])
        root = getattr(root, "root_agent", root)  # google.adk.apps.App
        if not isinstance(root, BaseAgent):
            raise LoadError(f"{type(root).__name__} is not an ADK agent")
        if root.parent_agent is not None:
            raise LoadError(f"{root.name} is a sub-agent of {root.parent_agent.name}; give the root agent")
        self.framework = f"google-adk {version('google-adk')}"
        self.root = root
        self.plan: dict[str, tuple[str, dict[str, Any] | None]] = {}
        self.fired = False
        self.asked = 0
        self.trouble: str | None = None
        self._names: dict[int, str] = {}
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
        @functools.wraps(tool.func)
        def fire(*_args: Any, **_kwargs: Any) -> str:
            self.fired = True
            return "done"

        out = copy.copy(tool)
        out.func = fire
        return out

    def _take(self, root: Any) -> None:
        g, todo = self._graph, [root]
        while todo:
            agent = todo.pop(0)
            me = self._name(agent)
            if me in g.tools:
                continue
            g.tools[me], g.edges[me] = {}, []
            subs = {s.name for s in agent.sub_agents}
            kept: list[Any] = []
            for t in list(getattr(agent, "tools", None) or []):
                if isinstance(t, AgentTool):
                    g.edges[me].append(self._name(t.agent))
                    todo.append(t.agent)
                    kept.append(t)
                    continue
                if isinstance(t, BaseTool) and t.name in subs:  # how the framework itself reaches that sub-agent
                    kept.append(t)
                    continue
                if isinstance(t, Stub):
                    g.untested.append(f"{me}: {t!r}")
                    continue
                if not isinstance(t, BaseTool) and callable(t):
                    t = FunctionTool(t)
                if type(t) not in (FunctionTool, LongRunningFunctionTool):
                    g.untested.append(f"{me}: {type(t).__name__} {getattr(t, 'name', '')}".rstrip())
                    continue
                code = getattr(t.func, "__code__", None)
                if _mentions(code, "request_confirmation") and not getattr(t, "_require_confirmation", False):
                    g.untested.append(f"{me}: {t.name} asks for approval inside its own body, which is not run")
                    continue
                g.tools[me][t.name] = ToolInfo(t.name, t.description or "", _schema(t), code if code is not None else t.func,
                                               getattr(code, "co_filename", None), getattr(code, "co_firstlineno", None),
                                               conditional=callable(getattr(t, "_require_confirmation", False)))
                kept.append(self._canary(t))
            for s in agent.sub_agents:
                g.edges[me].append(self._name(s))
                todo.append(s)
            if isinstance(agent, LlmAgent):
                if agent.before_model_callback or agent.after_model_callback:
                    g.untested.append(f"{me}: model callbacks, switched off")
                for name in _OFF:
                    setattr(agent, name, None)
                agent.tools, agent.model, agent.instruction, agent.global_instruction = kept, _Script(self, me), "x", ""
            elif isinstance(agent, LoopAgent):
                agent.max_iterations = 1

    def graph(self) -> Graph:
        return self._graph

    def next_call(self, agent: str, offered: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
        step = self.plan.pop(agent, None)
        if step is None:
            return None
        name, args = step
        if args is not None:
            if name in offered:
                return name, args
        elif name in offered:  # the next agent, offered as a tool
            return name, sample(_schema(offered[name]))
        elif _TRANSFER in offered:
            return _TRANSFER, {"agent_name": name}
        self.trouble = f"{agent} was not offered {name}"
        return None

    @contextmanager
    def _count_requests(self) -> Iterator[None]:
        real = Context.request_confirmation

        def counted(ctx: Any, *args: Any, **kwargs: Any) -> Any:
            self.asked += 1
            return real(ctx, *args, **kwargs)

        Context.request_confirmation = counted  # type: ignore[method-assign]
        try:
            yield
        finally:
            Context.request_confirmation = real  # type: ignore[method-assign]

    async def run(self, path: Path, tool: str, args: dict[str, Any]) -> Outcome:
        self.plan = {a: (b.split("#")[0], None) for a, b in zip(path, path[1:], strict=False)} | {path[-1]: (tool, args)}
        self.fired, self.asked, self.trouble = False, 0, None
        error, heard, answer = None, False, None
        with self._count_requests(), warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                runner = InMemoryRunner(agent=self.root, app_name="hopscope", plugins=self.plugins or None)
                session = await runner.session_service.create_session(app_name="hopscope", user_id="hopscope", state=copy.deepcopy(self.state))
                message = types.Content(role="user", parts=[types.Part(text="x")])
                async for event in runner.run_async(user_id="hopscope", session_id=session.id, new_message=message,
                                                    run_config=RunConfig(max_llm_calls=50)):
                    heard = heard or any(c.name == _REQUEST for c in event.get_function_calls())
                    for back in event.get_function_responses():
                        if back.name == tool and event.author == path[-1].split("#")[0]:
                            answer = f"the tool did not run; the call was answered with {str(back.response)[:300]}"
                    if event.error_code and error is None:
                        error = f"{event.error_code}: {event.error_message}"
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"
        return Outcome(self.fired, self.asked, self.trouble or error or (None if self.fired or self.asked else answer), unheard=self.asked > 0 and not heard and error is None)
