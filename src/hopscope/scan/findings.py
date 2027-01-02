"""Findings of ``hopscope scan``. The severity of an open agent follows from what its card says it can touch."""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from hopscope.probe.card import ProbeCard
from hopscope.scan.active import AccessCheck
from hopscope.scan.powers import Power, instructs_caller, read_powers


class Severity(enum.IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def sarif_level(self) -> str:
        return {Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}[self]


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    text: str


RULES: tuple[Rule, ...] = (
    Rule("HSS001", "OpenAgent", "The agent answered a request that carried no credential"),
    Rule("HSS002", "CardInstructsCaller", "The card gives instructions to the model that reads it"),
    Rule("HSS003", "AuthNotEnforced", "The card declares authentication but the agent answered without it"),
    Rule("HSS004", "NoDeclaredAuth", "The card declares no authentication and the endpoint could not be shown to require it"),
    Rule("HSS005", "CleartextInterface", "The card sends callers to an http:// address outside this machine"),
    Rule("HSS006", "CrossTenantScopeIgnored",
         "A mutation went through with a token whose team scope leaves out the agent's team"),
    Rule("HSS007", "CrossTenantAgentBinding",
         "A tool's agent binding was rewritten to an agent of another tenant"),
)


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    severity: Severity
    agent: str
    url: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"rule": self.rule, "severity": self.severity.label, "agent": self.agent, "url": self.url,
                "detail": self.detail}


@dataclass(frozen=True, slots=True)
class AgentReading:
    card: ProbeCard
    url: str
    declares_auth: bool
    access: AccessCheck
    powers: tuple[Power, ...]


def read_agent(card: ProbeCard, url: str, declares_auth: bool, access: AccessCheck) -> AgentReading:
    return AgentReading(card, url, declares_auth, access, read_powers(card))


def _weight(powers: tuple[Power, ...]) -> Severity:
    if any(p.critical for p in powers):
        return Severity.HIGH
    return Severity.MEDIUM if powers else Severity.LOW


def assess(r: AgentReading) -> list[Finding]:
    out: list[Finding] = []

    def add(rule: str, severity: Severity, detail: str) -> None:
        out.append(Finding(rule, severity, r.card.name, r.url, detail))

    touches = f"; the card mentions {', '.join(p.kind for p in r.powers)}" if r.powers else ""
    if r.access.access == "open":
        if r.declares_auth:
            add("HSS003", Severity.HIGH, r.access.why + touches)
        else:
            add("HSS001", _weight(r.powers), r.access.why + touches)
    elif not r.declares_auth and r.access.access != "enforced":
        add("HSS004", min(_weight(r.powers), Severity.MEDIUM), r.access.why + touches)
    if phrase := instructs_caller(r.card):
        add("HSS002", Severity.HIGH, f"card text: \"{phrase}\"")
    for u in r.card.urls:
        parts = urlsplit(u)
        host = parts.hostname or ""
        if parts.scheme == "http" and not (host in ("localhost", "0.0.0.0", "::1", "::") or host.startswith("127.")
                                           or host.endswith((".localhost", ".test"))):
            add("HSS005", Severity.MEDIUM, f"interface {u}")
            break
    return out


def worst(findings: list[Finding]) -> Severity | None:
    return max((f.severity for f in findings), default=None)
