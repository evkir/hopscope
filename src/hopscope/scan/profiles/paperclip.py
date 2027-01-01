"""Paperclip (GHSA-3xx2-mqjm-hg9x, CWE-639): the key-minting route omits the company check.

Listing the agents of a company is guarded, and serves as the negative control. Minting a key on an
agent is not guarded, and is the probe. The positive control is that same minting route against an
agent of the credential's own company, which is what makes a refusal attributable: Paperclip also
refuses a board mutation that carries no trusted ``Origin``, and by status alone that refusal cannot
be told apart from an authorization refusal. A control that mints leaves a key behind, and the
engine revokes what a control made exactly as it revokes what the probe made.

The credential handed to the scan must be able to mint a key inside its own company; on Paperclip
that is the ``agents:create`` permission. Without it the positive control is refused and every probe
is reported inconclusive, which is correct but reads like a clean result to anyone in a hurry.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import httpx

from hopscope.scan.findings import Severity
from hopscope.scan.profiles.base import Credential, Outcome, Resource

API = "/api"
KEY_NAME = "hopscope-scan"
TOKEN_PREFIX = "pcp_"
MAX_BODY = 64 << 10


def _call(client: httpx.Client, method: str, url: str, *, cookie: str | None = None,
          bearer: str | None = None, origin: str | None = None,
          body: Mapping[str, Any] | None = None) -> Outcome:
    headers: dict[str, str] = {}
    if cookie is not None:
        headers["Cookie"] = cookie
    if bearer is not None:
        headers["Authorization"] = f"Bearer {bearer}"
    if origin is not None:
        headers["Origin"] = origin
    with client.stream(method, url, headers=headers, json=body) as resp:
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


def _agents(doc: Any, scope: str) -> tuple[Resource, ...]:
    """Agents of one company, whether the route answers with a list or wraps it in a field."""
    if isinstance(doc, Mapping):
        doc = doc.get("agents")
    if not isinstance(doc, list):
        return ()
    out: list[Resource] = []
    for a in doc:
        if not isinstance(a, Mapping):
            continue
        agent_id = a.get("id")
        if not isinstance(agent_id, str):
            continue
        company = a.get("companyId")
        name = a.get("name")
        out.append(Resource(agent_id, company if isinstance(company, str) else scope,
                            name if isinstance(name, str) else agent_id, {}))
    return tuple(out)


def _minted(body: Any) -> str | None:
    """The token the mint handed back, found by its prefix rather than by a field name."""
    if isinstance(body, str):
        return body if body.startswith(TOKEN_PREFIX) else None
    if isinstance(body, Mapping):
        for value in body.values():
            found = _minted(value)
            if found is not None:
                return found
    if isinstance(body, Sequence) and not isinstance(body, (str, bytes)):
        for value in body:
            found = _minted(value)
            if found is not None:
                return found
    return None


def _key_id(body: Any) -> str | None:
    if not isinstance(body, Mapping):
        return None
    for field in ("id", "keyId", "key_id"):
        value = body.get(field)
        if isinstance(value, str):
            return value
    return None


class Paperclip:
    name = "paperclip"
    rule = "HSS006"
    severity = Severity.HIGH
    operations = ("issue-key",)
    effects = frozenset({"creates"})
    scope_noun = "company"
    resource_noun = "agent"

    def preflight(self, client: httpx.Client, base: str, cred: Credential) -> str | None:
        return None

    def enumerate(self, client: httpx.Client, base: str,
                  cred: Credential) -> tuple[int | None, tuple[Resource, ...]]:
        status: int | None = None
        found: list[Resource] = []
        for scope in cred.scopes:
            out = _call(client, "GET", f"{base}{API}/companies/{scope}/agents", cookie=cred.secret)
            status = out.status
            if out.status == 200:
                found.extend(_agents(out.body, scope))
        return status, tuple(found)

    def target_url(self, base: str, op: str, resource: Resource) -> str:
        return f"{base}{API}/agents/{resource.id}/keys"

    def _mint(self, client: httpx.Client, base: str, cred: Credential, resource: Resource) -> Outcome:
        return _call(client, "POST", self.target_url(base, "issue-key", resource),
                     cookie=cred.secret, origin=base, body={"name": KEY_NAME})

    def control_positive(self, client: httpx.Client, base: str, cred: Credential, op: str,
                         resource: Resource) -> Outcome:
        return self._mint(client, base, cred, resource)

    def control_negative(self, client: httpx.Client, base: str, cred: Credential, op: str,
                         resource: Resource) -> Outcome | None:
        return _call(client, "GET", f"{base}{API}/companies/{resource.scope}/agents", cookie=cred.secret)

    def probe(self, client: httpx.Client, base: str, cred: Credential, op: str,
              resource: Resource) -> Outcome:
        return self._mint(client, base, cred, resource)

    def impact(self, client: httpx.Client, base: str, cred: Credential, resource: Resource,
               probe: Outcome) -> Outcome | None:
        token = _minted(probe.body)
        if token is None:
            return None
        return _call(client, "GET", f"{base}{API}/companies/{resource.scope}/agents", bearer=token)

    def revoke(self, client: httpx.Client, base: str, cred: Credential, probe: Outcome) -> Outcome | None:
        key_id = _key_id(probe.body)
        if key_id is None:
            return None
        return _call(client, "DELETE", f"{probe.url}/{key_id}", cookie=cred.secret, origin=probe.url.split(API)[0])

    def succeeded(self, outcome: Outcome) -> bool:
        return outcome.status is not None and 200 <= outcome.status < 300

    def resource_to_dict(self, resource: Resource) -> dict[str, Any]:
        return {"id": resource.id, "name": resource.name, "company_id": resource.scope}


PAPERCLIP = Paperclip()
