"""Cross-tenant authorization scan, driven by credentials the operator already holds.

The verdict is differential rather than a reading of the product's words. A product can refuse a
narrowed credential for several unrelated reasons under one shared message, so a refusal is read as
clean only when it can be attributed to authorization. Where the probe route is also the control
route, that attribution comes from the same credential having just succeeded there against its own
tenant. Where the two routes differ, it comes from a negative control showing the credential refused
for that tenant on a route whose check is known to exist. Without it a probe is reported
inconclusive, never clean. Reading a refusal as "clean" is how this class of bug stays hidden.

What a probe does to the system it touches, and whether it leaves anything behind, belongs to the
profile rather than to this module: a profile whose probe creates something says so in ``effects``,
and the engine holds it to revoking what it made. Only loopback, ``.localhost`` and ``.test`` hosts
are contacted unless ``allow_remote`` is set. A credential never appears in a result, a report or a
log, and neither does anything a probe is handed back.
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
from hopscope.scan.findings import Finding
from hopscope.scan.profiles import CONTEXTFORGE, Credential, Profile, Resource
from hopscope.scan.profiles.base import Outcome
from hopscope.targets import check_target

SCHEMA = "hopscope.scan.cross-tenant/v1"

Verdict = Literal["finding", "clean", "inconclusive"]
Impact = Literal["confirmed", "not_confirmed"]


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
    impact: Impact | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"tenant": self.tenant, "operation": self.operation, "agent": self.agent,
                               "agent_id": self.agent_id, "url": self.url, "status": self.status,
                               "verdict": self.verdict, "why": self.why}
        if self.impact is not None:
            out["impact"] = self.impact
        return out


@dataclass(frozen=True, slots=True)
class ScanError:
    where: str
    reason: str


@dataclass(frozen=True, slots=True)
class CrossTenantResult:
    agents: tuple[Resource, ...]
    probes: tuple[Probe, ...]
    findings: tuple[Finding, ...]
    errors: tuple[ScanError, ...]
    profile: Profile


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


def tenant(label: str, token: str, teams: Sequence[str] | None = None) -> Credential:
    return Credential(label, token, tuple(teams) if teams is not None else token_teams(token))


def _client(transport: httpx.BaseTransport | None) -> httpx.Client:
    return httpx.Client(transport=transport, timeout=TIMEOUT_S, follow_redirects=False, trust_env=False)


def _unreached(profile: Profile, base: str, cred: Credential, op: str,
               resources: Sequence[Resource], why: str) -> list[Probe]:
    """Probes that were not sent, because the control showed the credential never reaches the gate."""
    return [Probe(cred.label, op, r.name, r.id, profile.target_url(base, op, r), None, "inconclusive", why)
            for r in resources]


def _own(profile: Profile, op: str) -> str:
    return f"one of its own {profile.scope_noun}'s {profile.resource_noun}s"


def _revoke_made(client: httpx.Client, base: str, profile: Profile, cred: Credential, made: Outcome,
                 where: str, errors: list[ScanError]) -> None:
    """Undo what a successful request changed. Failing to undo it is an error, never silence."""
    if "creates" in profile.effects:
        did = "created something"
        left = "it is still live and has to be removed by hand"
    elif "rebinds" in profile.effects:
        did = "rewrote the tool's agent binding"
        left = (f"it still points at the other {profile.scope_noun}'s {profile.resource_noun} "
                f"and has to be restored by hand")
    else:
        return
    revoked = profile.revoke(client, base, cred, made)
    if revoked is not None and not profile.succeeded(revoked):
        errors.append(ScanError(cred.label,
                                f"the {where} {did} and revoking it answered "
                                f"HTTP {revoked.status}; {left} ({revoked.url})"))


def _one(client: httpx.Client, base: str, profile: Profile, cred: Credential, op: str,
         resource: Resource, scope: str, errors: list[ScanError]) -> Probe:
    """One resource of another tenant: negative control, then the probe, then what it reached."""
    negative = profile.control_negative(client, base, cred, op, resource)
    if negative is not None and profile.succeeded(negative):
        return Probe(cred.label, op, resource.name, resource.id, profile.target_url(base, op, resource),
                     None, "inconclusive",
                     f"the credential reached {profile.scope_noun} {resource.scope} on the control route "
                     f"(HTTP {negative.status}), so it is not scoped and the probe would say nothing")
    probe = profile.probe(client, base, cred, op, resource)
    if not profile.succeeded(probe):
        return Probe(cred.label, op, resource.name, resource.id, probe.url, probe.status, "clean",
                     f"{op} on {profile.scope_noun} {resource.scope} was refused with HTTP {probe.status} "
                     f"while the same credential could {op} {_own(profile, op)}")
    reached = profile.impact(client, base, cred, resource, probe)
    impact: Impact | None = None
    if reached is not None:
        impact = "confirmed" if profile.succeeded(reached) else "not_confirmed"
    _revoke_made(client, base, profile, cred, probe,
                 f"probe on {profile.scope_noun} {resource.scope}", errors)
    return Probe(cred.label, op, resource.name, resource.id, probe.url, probe.status, "finding",
                 f"{op} on {profile.scope_noun} {resource.scope} answered HTTP {probe.status}, and that "
                 f"{profile.scope_noun} is outside the credential's scope ({scope}); the same credential "
                 f"could {op} {_own(profile, op)}", impact)


def _probe_credential(client: httpx.Client, base: str, profile: Profile, cred: Credential,
                      seen: Mapping[str, Resource], own: Sequence[Resource],
                      operations: Sequence[str], errors: list[ScanError]) -> list[Probe]:
    out: list[Probe] = []
    if not cred.scopes:
        errors.append(ScanError(cred.label, f"the token declares no {profile.scope_noun} scope, so it is "
                                            f"meant to reach every {profile.scope_noun}"))
        return out
    inside = [r for r in own if r.scope in cred.scopes]
    outside = [r for r in seen.values() if r.scope and r.scope not in cred.scopes]
    if not outside:
        errors.append(ScanError(cred.label, f"no {profile.resource_noun} of another {profile.scope_noun} "
                                            f"was listed, so there was nothing to probe"))
        return out
    scope = ", ".join(cred.scopes)
    for op in operations:
        if not inside:
            out.extend(_unreached(profile, base, cred, op, outside,
                                  f"no {profile.resource_noun} inside the credential's own scope, so the "
                                  f"control could not be run"))
            continue
        control = profile.control_positive(client, base, cred, op, inside[0])
        if not profile.succeeded(control):
            out.extend(_unreached(profile, base, cred, op, outside,
                                  f"the credential could not {op} {_own(profile, op)} either "
                                  f"(HTTP {control.status})"))
            continue
        _revoke_made(client, base, profile, cred, control,
                     f"control on the credential's own {profile.scope_noun}", errors)
        for r in outside:
            out.append(_one(client, base, profile, cred, op, r, scope, errors))
    return out


def scan_cross_tenant(gateway: str, tenants: Sequence[Credential], *,
                      operations: Sequence[str] | None = None, profile: Profile = CONTEXTFORGE,
                      allow_remote: bool = False,
                      transport: httpx.BaseTransport | None = None) -> CrossTenantResult:
    check_target(gateway, allow_remote=allow_remote)
    base = gateway.rstrip("/")
    ops = tuple(operations) if operations is not None else profile.operations
    probes: list[Probe] = []
    errors: list[ScanError] = []
    seen: dict[str, Resource] = {}
    visible: dict[str, tuple[Resource, ...]] = {}
    trusted: list[Credential] = []
    with _client(transport) as client:
        for t in tenants:
            try:
                status, resources = profile.enumerate(client, base, t)
            except httpx.HTTPError as exc:
                errors.append(ScanError(t.label, f"could not list {profile.resource_noun}s "
                                                 f"({type(exc).__name__})"))
                resources = ()
            else:
                if not resources:
                    errors.append(ScanError(t.label, f"no {profile.resource_noun}s were listed "
                                                     f"(HTTP {status})"))
            visible[t.label] = resources
            for r in resources:
                seen.setdefault(r.id, r)
            try:
                refused = profile.preflight(client, base, t)
            except httpx.HTTPError as exc:
                refused = f"the preflight could not be run ({type(exc).__name__})"
            if refused is not None:
                errors.append(ScanError(t.label, refused))
                continue
            trusted.append(t)
        for t in trusted:
            try:
                probes.extend(_probe_credential(client, base, profile, t, seen,
                                                visible.get(t.label, ()), ops, errors))
            except httpx.HTTPError as exc:
                errors.append(ScanError(t.label, f"probe failed ({type(exc).__name__})"))
    findings = tuple(Finding(profile.rule, profile.severity, p.agent, p.url, p.why)
                     for p in probes if p.verdict == "finding")
    return CrossTenantResult(tuple(seen.values()), tuple(probes), findings, tuple(errors), profile)


def _safe(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)


def result_to_dict(result: CrossTenantResult) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "version": __version__,
        "profile": result.profile.name,
        "agents": [result.profile.resource_to_dict(a) for a in result.agents],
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
