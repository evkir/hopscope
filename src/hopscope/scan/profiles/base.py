"""What a product profile must supply. The oracle itself stays in the engine, never here.

A profile knows one product: how its tenants and resources are listed, which route carries a control
whose answer is known in advance, which route is the probe, how a credential is carried, and whether
running the probe leaves anything behind. It does not decide what a status means for the verdict.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from hopscope.scan.findings import Severity


@dataclass(frozen=True, slots=True)
class Credential:
    """One credential the operator holds, and the tenant scope it was issued for."""

    label: str
    secret: str
    scopes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Resource:
    """A thing owned by one tenant. ``scope`` is that tenant, read from the document or the request."""

    id: str
    scope: str | None
    name: str
    payload: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class Outcome:
    """One request's answer. ``body`` is parsed JSON when there was any, else None."""

    status: int | None
    body: Any
    url: str


MAX_BODY = 64 << 10


def call_json(client: httpx.Client, method: str, url: str, secret: str,
              body: Mapping[str, Any] | None = None) -> Outcome:
    """One request carrying the credential, with the answer parsed as JSON when there was any."""
    with client.stream(method, url, headers={"Authorization": f"Bearer {secret}"}, json=body) as resp:
        status = resp.status_code
        raw = bytearray()
        for chunk in resp.iter_bytes():
            raw += chunk
            if len(raw) > MAX_BODY:
                return Outcome(status, None, url)
    if not raw:
        return Outcome(status, None, url)
    try:
        return Outcome(status, httpx.Response(200, content=bytes(raw)).json(), url)
    except ValueError:
        return Outcome(status, None, url)


class Profile(Protocol):
    name: str
    rule: str
    severity: Severity
    operations: tuple[str, ...]
    effects: frozenset[str]
    scope_noun: str
    resource_noun: str

    def preflight(self, client: httpx.Client, base: str, cred: Credential) -> str | None:
        """Check a guard the profile must satisfy to be measuring authz at all.

        Returns None when the guard was shown to be present and satisfied, or a reason when it was
        not, in which case nothing this credential reports can be trusted.
        """

    def enumerate(self, client: httpx.Client, base: str,
                  cred: Credential) -> tuple[int | None, tuple[Resource, ...]]: ...

    def target_url(self, base: str, op: str, resource: Resource) -> str:
        """Where the probe would go, whether or not it is sent."""

    def control_positive(self, client: httpx.Client, base: str, cred: Credential, op: str,
                         resource: Resource) -> Outcome: ...

    def control_negative(self, client: httpx.Client, base: str, cred: Credential, op: str,
                         resource: Resource) -> Outcome | None:
        """A route where this credential is known to be refused for the resource's tenant.

        None when the product has no such route, which is the case whenever the probe route is the
        only one: there the probe is that experiment.
        """

    def probe(self, client: httpx.Client, base: str, cred: Credential, op: str,
              resource: Resource) -> Outcome: ...

    def impact(self, client: httpx.Client, base: str, cred: Credential, resource: Resource,
               probe: Outcome) -> Outcome | None:
        """Whether what the probe handed back actually reaches the other tenant. None when the
        probe's own success is already the effect."""

    def revoke(self, client: httpx.Client, base: str, cred: Credential,
               probe: Outcome) -> Outcome | None:
        """Undo what the probe created. None when it created nothing."""

    def succeeded(self, outcome: Outcome) -> bool: ...

    def resource_to_dict(self, resource: Resource) -> dict[str, Any]:
        """The product's own field names, so a profile's JSON reads like the product it scanned."""
