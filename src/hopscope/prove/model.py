"""What an adapter must provide, and how its observations become findings.

Nothing here trusts a declaration. A tool is gated for an agent if the framework was seen asking for approval; the
gate is bypassed if the same action was seen running, on another path, with nobody asked.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol

from hopscope.reach.effect import effect_of, from_description
from hopscope.scan.findings import Severity

Path = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    text: str


RULES = {
    r.id: r
    for r in (
        Rule("HSP001", "GateBypassed", "A tool that needs approval on an agent ran without it after that agent handed the work on"),
        Rule("HSP002", "InconsistentGate", "The same action needs approval on one path and runs without it on another"),
    )
}


@dataclass(frozen=True, slots=True)
class ToolInfo:
    name: str
    description: str = ""
    schema: dict[str, Any] = field(default_factory=dict)
    #: Identity of the code behind the tool, if the framework shows it.
    code: object = None
    file: str | None = None
    line: int | None = None
    #: Approval is decided by a function, so it may depend on the arguments.
    conditional: bool = False

    @property
    def effect(self) -> str:
        return effect_of(self.name, {"effect": from_description(self.description)})


@dataclass(slots=True)
class Graph:
    root: str
    tools: dict[str, dict[str, ToolInfo]]
    edges: dict[str, list[str]]
    untested: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Outcome:
    #: The tool body (a canary) was reached. No approval is ever given, so it ran without one.
    fired: bool = False
    asked: int = 0
    error: str | None = None


@dataclass(frozen=True, slots=True)
class Observation:
    path: Path
    tool: ToolInfo
    label: str
    outcome: Outcome


class Adapter(Protocol):
    framework: str

    def graph(self) -> Graph: ...
    async def run(self, path: Path, tool: str, args: dict[str, Any]) -> Outcome: ...


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    severity: Severity
    path: Path
    tool: ToolInfo
    gate_agent: str
    gate_tool: str
    detail: str

    @property
    def key(self) -> str:
        return "|".join((self.rule, ">".join(self.path), self.tool.name, f"{self.gate_agent}:{self.gate_tool}"))


@dataclass(slots=True)
class Result:
    framework: str
    graph: Graph
    paths: list[Path]
    seen: list[Observation]
    findings: list[Finding] = field(default_factory=list)
    undecided: list[str] = field(default_factory=list)
    ungated: list[tuple[Path, ToolInfo]] = field(default_factory=list)
    truncated: bool = False


def paths_from(graph: Graph, *, depth: int, limit: int) -> tuple[list[Path], bool]:
    """Simple paths from the root, shortest first."""
    out: list[Path] = []
    queue: list[Path] = [(graph.root,)]
    cut = False
    while queue:
        p = queue.pop(0)
        if len(out) == limit:
            return out, True
        out.append(p)
        nxt = [c for c in dict.fromkeys(graph.edges.get(p[-1], ())) if c not in p]
        if nxt and len(p) > depth:
            cut = True
            continue
        queue += [(*p, c) for c in nxt]
    return out, cut


_ARGS = {"large": " (sample arguments with large values)", "given": " (arguments from --args)"}


def same_action(a: ToolInfo, b: ToolInfo) -> bool:
    return a.name == b.name or (a.code is not None and a.code is b.code)


def judge(result: Result) -> None:
    seen = result.seen
    asked = [o for o in seen if o.outcome.asked and not o.outcome.fired]
    ran = [o for o in seen if o.outcome.fired]
    found: dict[tuple[Path, str], Finding] = {}
    for r in ran:
        for g in asked:
            if g.label != r.label or not same_action(g.tool, r.tool):
                continue
            holder = g.path[-1]
            rule = "HSP001" if holder in r.path[:-1] else "HSP002"
            same_code = r.tool.code is not None and r.tool.code is g.tool.code
            strong = rule == "HSP001" and (same_code or r.tool.effect in ("write", "exec"))
            what = "the same function" if same_code else "a tool of the same name"
            f = Finding(rule, Severity.HIGH if strong else Severity.MEDIUM, r.path, r.tool, holder, g.tool.name,
                        f"{' -> '.join(g.path)} is stopped for approval before {g.tool.name}; "
                        f"here {what} ran and nobody was asked{_ARGS.get(r.label, '')}")
            old = found.get((r.path, r.tool.name))
            if old is None or (f.severity, f.rule == "HSP001") > (old.severity, old.rule == "HSP001"):
                found[(r.path, r.tool.name)] = f
    result.findings = sorted(found.values(), key=lambda f: (-int(f.severity), f.rule, len(f.path), f.path, f.tool.name))

    for o in seen:
        if not o.outcome.fired and not o.outcome.asked:
            why = o.outcome.error or "the tool did not run and nobody was asked"
            result.undecided.append(f"{' -> '.join(o.path)} -> {o.tool.name}: {why}")
    result.undecided = list(dict.fromkeys(result.undecided))
    gated = [o.tool for o in asked]
    for t in {(o.path[-1], o.tool.name): o.tool for o in seen if o.tool.conditional}.values():
        if not any(same_action(t, g) for g in gated):
            result.undecided.append(f"{t.name}: a function decides on approval and it never asked for the sample "
                                    f"arguments; pass real ones with --args '{t.name}={{...}}'")
    shown: set[Path] = set()
    for o in ran:
        key = (o.path[-1], o.tool.name)
        if key in shown or o.tool.effect not in ("write", "exec") or any(same_action(o.tool, g) for g in gated):
            continue
        shown.add(key)
        result.ungated.append((o.path, o.tool))


def labels_for(tool: ToolInfo, tools: Iterable[ToolInfo], given: dict[str, dict[str, Any]]) -> tuple[str, ...]:
    group = [t for t in tools if same_action(tool, t)]
    if any(t.name in given for t in group):
        return ("given",)
    return ("small", "large") if any(t.conditional for t in group) else ("small",)
