"""Cross-tenant authorization scan of an A2A gateway, driven by tokens the operator already holds.

The scan writes: it asks the gateway to set a field to the value that field already holds, so a
probe that succeeds changes nothing. Nothing is created and nothing is deleted. Only loopback,
``.localhost`` and ``.test`` hosts are contacted unless ``allow_remote`` is set. A token never
appears in a result, a report or a log.

The verdict is differential rather than a reading of the gateway's words. A gateway can refuse a
narrowed token for several unrelated reasons under one shared message, so each token is first asked
to mutate an agent inside its own scope. Only a token that passes that control says anything about
an agent outside it; without the control a probe is reported inconclusive, never clean. Reading a
refusal as "clean" is how this class of bug stays hidden.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from hopscope import __version__
from hopscope.probe.fetch import TIMEOUT_S
from hopscope.scan.findings import Finding, Severity
from hopscope.targets import check_target

SCHEMA = "hopscope.scan.cross-tenant/v1"
AGENTS_PATH = "/v1/a2a"
MAX_BODY = 64 << 10

Verdict = Literal["finding", "clean", "inconclusive"]


@dataclass(frozen=True, slots=True)
class Tenant:
    """One token the operator holds, and the team scope that token asked the gateway for."""

    label: str
    token: str
    teams: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class GatewayAgent:
    id: str
    name: str
    team_id: str | None
    visibility: str
    description: str | None

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "team_id": self.team_id, "visibility": self.visibility}


@dataclass(frozen=True, slots=True)
class Probe:
    tenant: str
    operation: str
    agent: str
    agent_id: str
    url: str
    status: int | None
    verdict: Verdict
    why: str

    def to_dict(self) -> dict[str, Any]:
        return {"tenant": self.tenant, "operation": self.operation, "agent": self.agent,
                "agent_id": self.agent_id, "url": self.url, "status": self.status,
                "verdict": self.verdict, "why": self.why}


@dataclass(frozen=True, slots=True)
class ScanError:
    where: str
    reason: str


@dataclass(frozen=True, slots=True)
class CrossTenantResult:
    agents: tuple[GatewayAgent, ...]
    probes: tuple[Probe, ...]
    findings: tuple[Finding, ...]
    errors: tuple[ScanError, ...]


def token_teams(token: str) -> tuple[str, ...]:
    """The ``teams`` claim of a JWT, read without verifying its signature.

    The token is the operator's own. The claim is read only to learn which scope was asked of the
    gateway, never to decide what the gateway ought to allow.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return ()
    segment = parts[1]
    try:
        payload = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return ()
    teams = payload.get("teams") if isinstance(payload, Mapping) else None
    if not isinstance(teams, list):
        return ()
    return tuple(t for t in teams if isinstance(t, str))


def tenant(label: str, token: str, teams: Sequence[str] | None = None) -> Tenant:
    return Tenant(label, token, tuple(teams) if teams is not None else token_teams(token))


def _client(transport: httpx.BaseTransport | None) -> httpx.Client:
    return httpx.Client(transport=transport, timeout=TIMEOUT_S, follow_redirects=False, trust_env=False)


def _call(client: httpx.Client, method: str, url: str, token: str,
          body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
    with client.stream(method, url, headers={"Authorization": f"Bearer {token}"}, json=body) as resp:
        status = resp.status_code
        raw = bytearray()
        for chunk in resp.iter_bytes():
            raw += chunk
            if len(raw) > MAX_BODY:
                return status, None
    if not raw:
        return status, None
    try:
        return status, httpx.Response(200, content=bytes(raw)).json()
    except ValueError:
        return status, None


def _agent(doc: Mapping[str, Any]) -> GatewayAgent | None:
    agent_id = doc.get("id")
    if not isinstance(agent_id, str):
        return None
    team = doc.get("teamId")
    if not isinstance(team, str):
        team = doc.get("team_id")
    name = doc.get("name")
    visibility = doc.get("visibility")
    description = doc.get("description")
    return GatewayAgent(agent_id, name if isinstance(name, str) else agent_id,
                        team if isinstance(team, str) else None,
                        visibility if isinstance(visibility, str) else "unknown",
                        description if isinstance(description, str) else None)


def list_agents(client: httpx.Client, base: str, t: Tenant) -> tuple[int, tuple[GatewayAgent, ...]]:
    status, doc = _call(client, "GET", base + AGENTS_PATH, t.token)
    if status != 200 or not isinstance(doc, list):
        return status, ()
    found = (_agent(a) for a in doc if isinstance(a, Mapping))
    return status, tuple(a for a in found if a is not None)


def _update(client: httpx.Client, base: str, t: Tenant, agent: GatewayAgent) -> tuple[int, str]:
    """Write the description the agent already has: allowed means allowed, and nothing changes."""
    url = f"{base}{AGENTS_PATH}/{agent.id}"
    status, _ = _call(client, "PUT", url, t.token, {"description": agent.description})
    return status, url


OPERATIONS = {"update": _update}


def _ok(status: int) -> bool:
    return 200 <= status < 300


def _unreached(t: Tenant, op: str, agents: Sequence[GatewayAgent], base: str, why: str) -> list[Probe]:
    """Probes that were not sent, because the control showed the token never reaches the scope gate."""
    return [Probe(t.label, op, a.name, a.id, f"{base}{AGENTS_PATH}/{a.id}", None, "inconclusive", why)
            for a in agents]


def _probe_tenant(client: httpx.Client, base: str, t: Tenant, seen: Mapping[str, GatewayAgent],
                  own: Sequence[GatewayAgent], operations: Sequence[str],
                  errors: list[ScanError]) -> list[Probe]:
    out: list[Probe] = []
    if not t.teams:
        errors.append(ScanError(t.label, "the token declares no team scope, so it is meant to reach every team"))
        return out
    inside = [a for a in own if a.team_id in t.teams]
    outside = [a for a in seen.values() if a.team_id and a.team_id not in t.teams]
    if not outside:
        errors.append(ScanError(t.label, "no agent of another team was listed, so there was nothing to probe"))
        return out
    scope = ", ".join(t.teams)
    for op in operations:
        run = OPERATIONS[op]
        if not inside:
            out.extend(_unreached(t, op, outside, base,
                                  "no agent inside the token's own scope, so the control could not be run"))
            continue
        control, _ = run(client, base, t, inside[0])
        if not _ok(control):
            out.extend(_unreached(t, op, outside, base,
                                  f"the token could not {op} an agent of its own team either (HTTP {control})"))
            continue
        for a in outside:
            status, url = run(client, base, t, a)
            if _ok(status):
                out.append(Probe(t.label, op, a.name, a.id, url, status, "finding",
                                 f"{op} on team {a.team_id} answered HTTP {status}, and that team is outside the "
                                 f"token's scope ({scope}); the same token could {op} an agent of its own team"))
            else:
                out.append(Probe(t.label, op, a.name, a.id, url, status, "clean",
                                 f"{op} on team {a.team_id} was refused with HTTP {status} while the same token "
                                 f"could {op} an agent of its own team"))
    return out


def scan_cross_tenant(gateway: str, tenants: Sequence[Tenant], *, operations: Sequence[str] = ("update",),
                      allow_remote: bool = False,
                      transport: httpx.BaseTransport | None = None) -> CrossTenantResult:
    check_target(gateway, allow_remote=allow_remote)
    base = gateway.rstrip("/")
    probes: list[Probe] = []
    errors: list[ScanError] = []
    seen: dict[str, GatewayAgent] = {}
    visible: dict[str, tuple[GatewayAgent, ...]] = {}
    with _client(transport) as client:
        for t in tenants:
            try:
                status, agents = list_agents(client, base, t)
            except httpx.HTTPError as exc:
                errors.append(ScanError(t.label, f"could not list agents ({type(exc).__name__})"))
                continue
            if not agents:
                errors.append(ScanError(t.label, f"no agents were listed (HTTP {status})"))
            visible[t.label] = agents
            for a in agents:
                seen.setdefault(a.id, a)
        for t in tenants:
            try:
                probes.extend(_probe_tenant(client, base, t, seen, visible.get(t.label, ()), operations, errors))
            except httpx.HTTPError as exc:
                errors.append(ScanError(t.label, f"probe failed ({type(exc).__name__})"))
    findings = tuple(Finding("HSS006", Severity.HIGH, p.agent, p.url, p.why)
                     for p in probes if p.verdict == "finding")
    return CrossTenantResult(tuple(seen.values()), tuple(probes), findings, tuple(errors))


def _safe(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)


def result_to_dict(result: CrossTenantResult) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "version": __version__,
        "agents": [a.to_dict() for a in result.agents],
        "probes": [p.to_dict() for p in result.probes],
        "findings": [f.to_dict() for f in result.findings],
        "errors": [{"where": e.where, "reason": e.reason} for e in result.errors],
    }


def format_report(result: CrossTenantResult) -> str:
    counts = {v: sum(p.verdict == v for p in result.probes) for v in ("finding", "clean", "inconclusive")}
    lines = [f"{len(result.agents)} agents, {len(result.probes)} probes"]
    lines += [f"error  {_safe(e.where)}: {_safe(e.reason)}" for e in result.errors]
    lines.append("")
    lines += [f"{f.severity.name:<6} {f.rule}  {_safe(f.agent)}: {_safe(f.detail)}" for f in result.findings]
    if not result.findings:
        lines.append("no findings")
    lines.append(f"{counts['finding']} findings, {counts['clean']} clean, {counts['inconclusive']} inconclusive")
    if counts["inconclusive"]:
        lines.append("an inconclusive probe never reached the scope gate and is not a clean result")
    return "\n".join(lines)


def result_to_sarif(result: CrossTenantResult) -> dict[str, Any]:
    from hopscope import __version__
    from hopscope.scan.findings import RULES
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "hopscope-scan-cross-tenant", "version": __version__,
                                "informationUri": "https://github.com/evkir/hopscope",
                                "rules": [{"id": r.id, "name": r.name, "shortDescription": {"text": r.text}} for r in RULES]}},
            "results": [
                {"ruleId": f.rule, "level": f.severity.sarif_level, "message": {"text": f"{f.agent}: {f.detail}"},
                 "locations": [{"logicalLocations": [{"name": f.agent, "fullyQualifiedName": f.url, "kind": "module"}]}]}
                for f in result.findings
            ],
        }],
    }
