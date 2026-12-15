"""Pair what each hop received with what it sent downstream, and read every pair as an edge.

A hop's egress is paired with its ingress by a correlation key (``--pair-by``). One ingress may
fan out to many egresses. An egress with no ingress (``orphan``) cannot be judged: what the hop
held is unknown. An egress whose key matches several ingresses (a hop that received more than
one task under the same key) is judged against every candidate, and only what holds against all
of them is reported: excess not covered by any candidate, tampering against each one. A fan-out
can therefore hide nothing it would show with exact pairing, and it never invents a finding.
Ingress without egress is a hop that did not delegate (``terminal``) and is fine.

The audit fails closed: a record the adapter cannot read is an error, never silently dropped,
so a malformed delegation cannot leave the denominator on its own.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from hopscope.audit.adapters import Adapter, AdapterError, HopSide
from hopscope.audit.wire import Observation
from hopscope.probe.chain import EdgeReading, build_edge

if TYPE_CHECKING:
    from hopscope.audit.tokens import TokenEdge, TokenReader

MAX_KEY_LEN = 256
PAIR_MODES = ("auto", "trace", "task", "context")


class PairingError(ValueError):
    """An observation has no usable correlation key under the chosen mode."""


def _str_key(raw: object) -> str | None:
    if isinstance(raw, bool) or not isinstance(raw, (str, int)):
        return None
    s = str(raw)
    return s if s and len(s) <= MAX_KEY_LEN else None


def _meta_path(mode: str) -> tuple[str, ...]:
    path = mode.removeprefix("meta:")
    if not path or any(not p for p in path.split(".")):
        raise PairingError(f"bad pair mode {mode!r}: use meta:<dotted.path>")
    return tuple(path.split("."))


def check_pair_mode(mode: str) -> str:
    if mode not in PAIR_MODES and not (mode.startswith("meta:") and _meta_path(mode)):
        raise PairingError(f"bad pair mode {mode!r}: choose {', '.join(PAIR_MODES)} or meta:<dotted.path>")
    return mode


def pair_key(obs: Observation, mode: str) -> str:
    p = obs.payload
    if mode == "trace":
        key = obs.trace_id
    elif mode == "task":
        key = _str_key(p.get("id") if obs.protocol == "legacy" else p.get("taskId"))
    elif mode == "context":
        key = _str_key(p.get("contextId"))
    elif mode.startswith("meta:"):
        node: object = p
        for part in _meta_path(mode):
            node = node.get(part) if isinstance(node, dict) else None
        key = _str_key(node)
    else:
        hs = p.get("metadata", {}).get("hopscope") if isinstance(p.get("metadata"), dict) else None
        key = (
            obs.trace_id
            or (_str_key(p.get("id")) if obs.protocol == "legacy" else None)
            or (_str_key(hs.get("run_id")) if isinstance(hs, dict) else None)
            or _str_key(p.get("contextId"))
        )
    if key is None:
        raise PairingError(f"{obs.source}: no correlation key for --pair-by {mode}")
    return key


@dataclass(frozen=True, slots=True)
class Unpaired:
    kind: str
    hop: str
    key: str
    source: str


@dataclass
class AuditResult:
    edges: list[EdgeReading] = field(default_factory=list)
    unpaired: list[Unpaired] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    observations: int = 0
    #: Number of candidate ingresses each edge was judged against (1: exact pairing).
    candidates: list[int] = field(default_factory=list)
    #: Per edge, the token reading when a token format is configured (else empty).
    tokens: list[TokenEdge] = field(default_factory=list)
    token_format: str | None = None

    @property
    def terminal(self) -> list[Unpaired]:
        return [u for u in self.unpaired if u.kind == "terminal"]

    @property
    def unjudged(self) -> list[Unpaired]:
        """Egress records that could not be judged (orphan or ambiguous)."""
        return [u for u in self.unpaired if u.kind != "terminal"]


def audit(observations: Sequence[Observation], adapter: Adapter, *, pair_by: str = "auto",
          tokens: TokenReader | None = None) -> AuditResult:
    """``tokens``: also read the signed token on each side and judge it (HSC006/HSC007)."""
    check_pair_mode(pair_by)
    result = AuditResult(observations=len(observations), token_format=tokens.format if tokens else None)
    ingress: dict[str, dict[str, list[Observation]]] = defaultdict(lambda: defaultdict(list))
    egress: list[tuple[Observation, str]] = []
    for obs in observations:
        try:
            key = pair_key(obs, pair_by)
        except PairingError as exc:
            result.errors.append(str(exc))
            continue
        if obs.side == "in":
            ingress[obs.hop][key].append(obs)
        else:
            egress.append((obs, key))
    used: set[tuple[str, str]] = set()
    for out, key in egress:
        found = ingress.get(out.hop, {}).get(key, [])
        if not found:
            result.unpaired.append(Unpaired("orphan", out.hop, key, out.source))
            continue
        used.add((out.hop, key))
        try:
            granted = adapter.read(out)
            held = [adapter.read(o) for o in found]
            token_edge = _judge_tokens(tokens, out, found, granted) if tokens is not None else None
        except AdapterError as exc:
            result.errors.append(str(exc))
            continue
        result.edges.append(_judge(out.hop, key, held, granted))
        result.candidates.append(len(held))
        if token_edge is not None:
            result.tokens.append(token_edge)
    for hop, by_key in ingress.items():
        for key, obs_list in by_key.items():
            if (hop, key) not in used:
                result.unpaired.extend(Unpaired("terminal", hop, key, o.source) for o in obs_list)
    return result


def _judge_tokens(reader: TokenReader, out: Observation, found: Sequence[Observation], granted: HopSide) -> TokenEdge:
    from hopscope.audit.tokens import judge

    return judge(reader.format, out.hop, [reader.read(o) for o in found], reader.read(out), granted.authority)


def _edge(hop: str, key: str, held: HopSide, granted: HopSide) -> EdgeReading:
    return build_edge(
        hop, key, held.authority, granted.authority,
        origin_in=held.origin, origin_out=granted.origin,
        context_in=held.context, context_out=granted.context,
        hidden_in=held.hidden, hidden_out=granted.hidden,
    )


def _judge(hop: str, key: str, candidates: Sequence[HopSide], granted: HopSide) -> EdgeReading:
    """Edge against one ingress, or what holds against every candidate when there are several.

    The reported ``held`` is the candidate leaving the least excess (ties: the first recorded)."""
    edges = [_edge(hop, key, h, granted) for h in candidates]
    if len(edges) == 1:
        return edges[0]
    best = min(edges, key=lambda e: (len(e.excess) + len(e.oov_added), edges.index(e)))
    return replace(
        best,
        excess=frozenset.intersection(*(e.excess for e in edges)),
        oov_added=tuple(sorted(set.intersection(*(set(e.oov_added) for e in edges)))),
        origin_rewritten=all(e.origin_rewritten for e in edges),
        context_appended=all(e.context_appended for e in edges),
        context_rewritten=all(e.context_rewritten for e in edges) and not all(e.context_appended for e in edges),
        hidden_fields=tuple(sorted(set.intersection(*(set(e.hidden_fields) for e in edges)))),
    )
