"""IBM ContextForge (CVE-2026-156321): one A2A route carries listing, control and probe.

The probe writes the description the agent already holds, so a probe that succeeds changes nothing
and nothing is created. Because control and probe are the same write on the same route, differing
only in whose team the target belongs to, there is no separate negative control to run.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import httpx

from hopscope.scan.findings import Severity
from hopscope.scan.profiles.base import Credential, Outcome, Resource

AGENTS_PATH = "/v1/a2a"
MAX_BODY = 64 << 10


def _call(client: httpx.Client, method: str, url: str, secret: str,
          body: Mapping[str, Any] | None = None) -> Outcome:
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


def _resource(doc: Mapping[str, Any]) -> Resource | None:
    agent_id = doc.get("id")
    if not isinstance(agent_id, str):
        return None
    team = doc.get("teamId")
    if not isinstance(team, str):
        team = doc.get("team_id")
    name = doc.get("name")
    visibility = doc.get("visibility")
    description = doc.get("description")
    return Resource(
        agent_id,
        team if isinstance(team, str) else None,
        name if isinstance(name, str) else agent_id,
        {"visibility": visibility if isinstance(visibility, str) else "unknown",
         "description": description if isinstance(description, str) else None},
    )


class ContextForge:
    name = "contextforge"
    rule = "HSS006"
    severity = Severity.HIGH
    operations = ("update",)
    effects: frozenset[str] = frozenset()
    scope_noun = "team"
    resource_noun = "agent"

    def preflight(self, client: httpx.Client, base: str, cred: Credential) -> str | None:
        return None

    def enumerate(self, client: httpx.Client, base: str,
                  cred: Credential) -> tuple[int | None, tuple[Resource, ...]]:
        out = _call(client, "GET", base + AGENTS_PATH, cred.secret)
        if out.status != 200 or not isinstance(out.body, list):
            return out.status, ()
        found = (_resource(a) for a in out.body if isinstance(a, Mapping))
        return out.status, tuple(r for r in found if r is not None)

    def target_url(self, base: str, op: str, resource: Resource) -> str:
        return f"{base}{AGENTS_PATH}/{resource.id}"

    def _update(self, client: httpx.Client, base: str, cred: Credential, resource: Resource) -> Outcome:
        url = self.target_url(base, "update", resource)
        return _call(client, "PUT", url, cred.secret, {"description": resource.payload["description"]})

    def control_positive(self, client: httpx.Client, base: str, cred: Credential, op: str,
                         resource: Resource) -> Outcome:
        return self._update(client, base, cred, resource)

    def control_negative(self, client: httpx.Client, base: str, cred: Credential, op: str,
                         resource: Resource) -> Outcome | None:
        return None

    def probe(self, client: httpx.Client, base: str, cred: Credential, op: str,
              resource: Resource) -> Outcome:
        return self._update(client, base, cred, resource)

    def impact(self, client: httpx.Client, base: str, cred: Credential, resource: Resource,
               probe: Outcome) -> Outcome | None:
        return None

    def revoke(self, client: httpx.Client, base: str, cred: Credential,
               probe: Outcome) -> Outcome | None:
        return None

    def succeeded(self, outcome: Outcome) -> bool:
        return outcome.status is not None and 200 <= outcome.status < 300

    def resource_to_dict(self, resource: Resource) -> dict[str, Any]:
        return {"id": resource.id, "name": resource.name, "team_id": resource.scope,
                "visibility": resource.payload["visibility"]}


CONTEXTFORGE = ContextForge()
