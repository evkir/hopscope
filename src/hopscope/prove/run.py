"""Drive every path to every tool once and judge what was seen."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from hopscope.prove.guard import no_side_effects
from hopscope.prove.model import Adapter, Observation, Outcome, Result, judge, labels_for, paths_from
from hopscope.prove.sample import sample

TIMEOUT = 30.0


async def prove(adapter: Adapter, *, given: dict[str, dict[str, Any]] | None = None, depth: int = 6, limit: int = 200,
                timeout: float = TIMEOUT, tick: Callable[[], None] | None = None) -> Result:
    given = given or {}
    graph = adapter.graph()
    paths, cut = paths_from(graph, depth=depth, limit=limit)
    every = [t for tools in graph.tools.values() for t in tools.values()]
    result = Result(adapter.framework, graph, paths, [], truncated=cut)
    for path in paths:
        for tool in graph.tools[path[-1]].values():
            for label in labels_for(tool, every, given):
                args = given.get(tool.name)
                if args is None:
                    args = sample(tool.schema, large=label == "large") if tool.schema else {}
                with no_side_effects() as refused:
                    try:
                        seen = await asyncio.wait_for(adapter.run(path, tool.name, args), timeout)
                    except TimeoutError:
                        seen = Outcome(error=f"no end after {timeout:g} s")
                if refused and not seen.fired and not seen.asked:
                    seen = Outcome(error=f"the project's code tried to {', '.join(dict.fromkeys(refused))}; refused")
                result.seen.append(Observation(path, tool, label, seen))
                if tick:
                    tick()
    judge(result)
    return result
