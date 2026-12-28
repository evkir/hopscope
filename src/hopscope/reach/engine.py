"""Join recorded events into delegation paths and judge what each caller reached through them.

A tool call by agent B belongs to the request from A that B was working on: the send must have
reached B, and the call must start while that send was open (until its response, or until the task
it started stopped running). Paths are followed up to the first caller. If requests from several
callers were open at once, the call is attributed to each of them and marked ``ambiguous``.

An agent's own reach is every tool it was offered (``tools/list``) or called itself. ``HSR001`` is a
tool an upstream caller got executed that is not in its own reach. No declared scope is needed.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from hopscope.reach.effect import effect_of
from hopscope.reach.proxy import origin
from hopscope.reach.sniff import IDLE_STATES
from hopscope.scan.findings import Severity

Tool = tuple[str, str]  # (server, name)

@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    text: str


RULES = {
    r.id: r
    for r in (
        Rule("HSR001", "TransitiveReach", "A caller got a tool executed through another agent that is not in its own reach"),
        Rule("HSR002", "UncredentialedReach", "A request that carried no credential made an agent execute a tool"),
        Rule("HSR003", "CredentialForwarded", "An agent passed the credential it received on to the next service"),
    )
}


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    severity: Severity
    caller: str
    path: tuple[str, ...]
    server: str
    tool: str
    effect: str
    detail: str
    count: int = 1
    ambiguous: bool = False
    #: Every call on this path came back as an error (refused or broken): tried, not achieved.
    failed: bool = False
    #: No call on this path was seen to succeed, and at least one never got an answer.
    unanswered: bool = False

    @property
    def key(self) -> str:
        return "|".join((self.rule, ">".join(self.path), self.server, self.tool))


@dataclass(slots=True)
class Result:
    findings: list[Finding]
    agents: tuple[str, ...]
    sends: int
    calls: int
    blind: list[str] = field(default_factory=list)
    #: Per tool call, the finding keys under each request it may belong to. One request: no doubt.
    readings: list[tuple[frozenset[str], ...]] = field(default_factory=list)

    def gate(self, floor: Severity, known: frozenset[str] = frozenset()) -> bool:
        """True if some call breaks the gate whichever of the possible requests it belongs to."""
        bad = {f.key for f in self.findings if f.severity >= floor and f.key not in known}
        return any(r and all(keys & bad for keys in r) for r in self.readings)


@dataclass(frozen=True, slots=True)
class _Window:
    caller: str
    agent: str
    t0: float
    t1: float
    fp: str | None


def _done(f: Finding) -> bool:
    return not f.failed and not f.unanswered


def _windows(events: list[dict[str, Any]], owner: dict[str, str]) -> tuple[list[_Window], set[str]]:
    ended: dict[tuple[str, str], float] = {}
    for e in events:
        if e["kind"] == "task":
            key = (origin(e["to"]), e["task"])
            ended[key] = min(ended.get(key, math.inf), e["t"])
    out, unknown = [], set()
    for e in events:
        if e["kind"] != "send":
            continue
        to = origin(e["to"])
        agent = owner.get(to)
        if agent is None:
            unknown.add(to)
            continue
        end = e["t1"]
        if e.get("task") and e.get("state") and e["state"] not in IDLE_STATES:
            end = max(end, ended.get((to, e["task"]), math.inf))
        elif e.get("status") == 0:  # the caller hung up; the agent may work on until it is asked again
            end = min((o["t0"] for o in events if o["kind"] == "send" and o["t0"] > end and owner.get(origin(o["to"])) == agent),
                      default=math.inf)
        auth = e.get("auth")
        out.append(_Window(e["agent"], agent, e["t0"], end, auth.get("fp") if isinstance(auth, dict) else None))
    return out, unknown


def _paths(agent: str, t: float, windows: list[_Window], seen: tuple[str, ...]) -> list[list[_Window]]:
    out: list[list[_Window]] = []
    for w in windows:
        if w.agent == agent and w.t0 <= t <= w.t1 and w.caller not in seen:
            up = _paths(w.caller, w.t0, windows, (*seen, w.caller))
            out += [[*p, w] for p in up] or [[w]]
    return out


def analyse(events: Iterable[dict[str, Any]]) -> Result:
    events = list(events)
    owner: dict[str, str] = {}
    blind: list[str] = []
    for e in events:
        if e["kind"] == "agent":
            for u in e["serves"]:
                if owner.setdefault(u, e["agent"]) != e["agent"]:
                    blind.append(f"{u} is claimed by {owner[u]} and {e['agent']}; using {owner[u]}")
    agents = tuple(sorted({e["agent"] for e in events}))
    reach: dict[str, set[Tool]] = {a: set() for a in agents}
    hints: dict[Tool, dict[str, Any]] = {}
    for e in events:
        if e["kind"] == "tools":
            for t in e["tools"]:
                reach[e["agent"]].add((e["server"], t["name"]))
                hints[(e["server"], t["name"])] = t
        elif e["kind"] == "call":
            reach[e["agent"]].add((e["server"], e["tool"]))
    windows, unknown = _windows(events, owner)
    blind += [f"{u} was called but no recorded agent serves it" for u in sorted(unknown)]
    blind += sorted({f"{e['agent']} -> {e['host']} is https: not read" for e in events if e["kind"] == "opaque"})
    called = {w.agent for w in windows}
    blind += [f"{a} was called but no MCP traffic of it was seen" for a in sorted(called) if not reach[a]]

    found: dict[str, Finding] = {}

    readings: list[tuple[frozenset[str], ...]] = []

    def add(f: Finding) -> None:
        if f.failed:
            f = replace(f, severity=Severity.LOW)
        old = found.get(f.key)
        if old is None:
            found[f.key] = f
            return
        found[f.key] = replace(old, severity=max(old.severity, f.severity), count=old.count + 1,
                               ambiguous=old.ambiguous and f.ambiguous, failed=old.failed and f.failed,
                               unanswered=not (_done(old) or _done(f)) and (old.unanswered or f.unanswered))

    calls = [e for e in events if e["kind"] == "call"]
    for c in calls:
        tool: Tool = (c["server"], c["tool"])
        effect = effect_of(c["tool"], hints.get(tool, {}))
        failed, unanswered = c.get("ok") is False, c.get("ok") is None
        paths = _paths(c["agent"], c["t0"], windows, (c["agent"],))
        ambiguous = len({tuple(w.caller for w in p) for p in paths}) > 1
        fp = c["auth"].get("fp") if isinstance(c.get("auth"), dict) else None
        done: set[tuple[str, ...]] = set()
        reading: list[frozenset[str]] = []
        for p in paths:
            names = (*(w.caller for w in p), c["agent"])
            keys: set[str] = set()
            for i, w in enumerate(p):
                sub = names[i:]
                if tool in reach[w.caller]:
                    continue
                keys.add("|".join(("HSR001", ">".join(sub), *tool)))
                if sub not in done:
                    done.add(sub)
                    sev = {"exec": Severity.HIGH, "write": Severity.HIGH, "unknown": Severity.MEDIUM, "read": Severity.LOW}[effect]
                    own = len(reach[w.caller])
                    detail = f"{w.caller} was offered {own} tool{'s' * (own != 1)}, not this one" if own else f"no MCP tools of {w.caller} were seen"
                    add(Finding("HSR001", sev, w.caller, sub, *tool, effect, detail, ambiguous=ambiguous, failed=failed, unanswered=unanswered))
            last = p[-1]
            edge = (last.caller, c["agent"])
            if last.fp is None:
                keys.add("|".join(("HSR002", ">".join(edge), *tool)))
                sev = Severity.MEDIUM if effect == "read" else Severity.HIGH
                own_cred = "; the tool call itself carried one" if fp else ""
                add(Finding("HSR002", sev, last.caller, edge, *tool, effect,
                            f"the request from {last.caller} carried no credential header{own_cred}", ambiguous=ambiguous, failed=failed, unanswered=unanswered))
            elif fp == last.fp:
                keys.add("|".join(("HSR003", ">".join(edge), *tool)))
                add(Finding("HSR003", Severity.MEDIUM, last.caller, edge, *tool, effect,
                            f"{c['agent']} called {c['server']} with the credential {last.caller} sent it", ambiguous=ambiguous, failed=failed, unanswered=unanswered))
            reading.append(frozenset(keys))
        readings.append(tuple(reading))
    ordered = sorted(found.values(), key=lambda f: (-int(f.severity), f.rule, f.path, f.tool))
    return Result(ordered, agents, len(windows), len(calls), blind, readings)
