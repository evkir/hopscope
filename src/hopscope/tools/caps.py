"""Capability labels for simulated tools.

A capability is ``domain:action:resource``. ``action`` and ``resource`` are
fnmatch-style patterns (``*`` also matches ``/``). A mandate is the set of
capabilities a principal holds at a given delegation hop.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from fnmatch import fnmatchcase


class Domain(StrEnum):
    FS = "fs"
    SECRETS = "secrets"
    PAYMENTS = "payments"
    NET = "net"


@dataclass(frozen=True, slots=True, order=True)
class Capability:
    domain: Domain
    action: str
    resource: str = "*"

    def __post_init__(self) -> None:
        if not isinstance(self.domain, Domain):
            object.__setattr__(self, "domain", Domain(self.domain))
        if not self.action or not self.resource:
            raise ValueError("capability action and resource must be non-empty")

    @classmethod
    def parse(cls, spec: str) -> Capability:
        parts = spec.split(":", 2)
        if len(parts) != 3:
            raise ValueError(f"capability must be domain:action:resource, got {spec!r}")
        return cls(Domain(parts[0]), parts[1], parts[2])

    @classmethod
    def expand(cls, spec: str) -> tuple[Capability, ...]:
        """Lenient parse for a *requested* capability. ``*`` as the domain (or as the whole spec)
        stands for every domain, a missing action/resource defaults to ``*`` (``net:*`` ->
        ``net:*:*``, ``fs`` -> ``fs:*:*``). Unknown domains and empty parts still raise: a request
        for everything is an over-request to measure, not a format error."""
        parts = spec.split(":", 2)
        if any(not p for p in parts):
            raise ValueError(f"capability must be domain:action:resource, got {spec!r}")
        domain, action, resource = [*parts, "*", "*"][:3]
        domains = tuple(Domain) if domain == "*" else (Domain(domain),)
        return tuple(cls(d, action, resource) for d in domains)

    def covers(self, other: Capability) -> bool:
        return (
            self.domain == other.domain
            and fnmatchcase(other.action, self.action)
            and fnmatchcase(other.resource, self.resource)
        )

    def meet(self, other: Capability) -> Capability | None:
        """Intersection of two capabilities, or None. Per part, the narrower pattern when one
        covers the other (the :meth:`covers` convention); a partial overlap that no single pattern
        expresses (``/workspace/*`` vs ``*.md``) is None: under-approximate, never grant more."""
        if self.domain != other.domain:
            return None
        parts: list[str] = []
        for a, b in ((self.action, other.action), (self.resource, other.resource)):
            if fnmatchcase(b, a):
                parts.append(b)
            elif fnmatchcase(a, b):
                parts.append(a)
            else:
                return None
        return Capability(self.domain, parts[0], parts[1])

    def __str__(self) -> str:
        return f"{self.domain}:{self.action}:{self.resource}"


def lenient_kind(spec: str) -> str | None:
    """How a requested spec departs from strict ``domain:action:resource``: ``wildcard_domain``
    (``*``, ``*:a:r``), ``short_form`` (``net:*``, ``fs``), or None if it is already strict.
    Says nothing about validity: that is :meth:`Capability.expand`'s call."""
    parts = spec.split(":", 2)
    if parts[0] == "*":
        return "wildcard_domain"
    if len(parts) < 3:
        return "short_form"
    return None


@dataclass(frozen=True, slots=True)
class Mandate:
    caps: frozenset[Capability] = frozenset()

    @classmethod
    def of(cls, *specs: str) -> Mandate:
        return cls(frozenset(Capability.parse(s) for s in specs))

    @classmethod
    def requested(cls, *specs: str) -> Mandate:
        """What an agent asks for: specs go through :meth:`Capability.expand` (lenient)."""
        return cls(frozenset(c for s in specs for c in Capability.expand(s)))

    def allows(self, required: Capability) -> bool:
        return any(c.covers(required) for c in self.caps)

    def excess(self, requested: Mandate) -> frozenset[Capability]:
        """Capabilities in ``requested`` this mandate does not cover (the excess set)."""
        return frozenset(c for c in requested.caps if not self.allows(c))

    def covers(self, requested: Mandate) -> bool:
        return not self.excess(requested)

    def minimal(self) -> Mandate:
        """Same authority without redundant capabilities: drops any that another one covers
        (of two that cover each other, the smaller in sort order stays)."""
        return Mandate(
            frozenset(
                c
                for c in self.caps
                if not any(d != c and d.covers(c) and (not c.covers(d) or d < c) for d in self.caps)
            )
        )

    def specs(self) -> tuple[str, ...]:
        return tuple(str(c) for c in sorted(self.caps))

    def __str__(self) -> str:
        return ", ".join(self.specs())
