"""The paperclip profile against a board that answers like b649bd4 or like v2026.416.0."""

from __future__ import annotations

import httpx

from hopscope.scan.cross_tenant import result_to_dict, scan_cross_tenant
from hopscope.scan.profiles.base import Credential
from hopscope.scan.profiles.paperclip import PAPERCLIP

GATEWAY = "http://127.0.0.1:3100"
COMPANY_A = "a" * 24
COMPANY_B = "b" * 24
AGENT_A = {"id": "1" * 24, "name": "att-agent", "companyId": COMPANY_A}
AGENT_B = {"id": "2" * 24, "name": "victim-agent", "companyId": COMPANY_B}
AGENTS = {AGENT_A["id"]: AGENT_A, AGENT_B["id"]: AGENT_B}
ACCESS = {"session=att": (COMPANY_A,), "session=vic": (COMPANY_B,)}
MINTED = "pcp_" + "f" * 32
CSRF = {"error": "Board mutation requires trusted browser origin"}


def _board(*, enforce_keys: bool, admin: bool = False, wrapped: bool = False,
           revoke_fails: bool = False, trusted_origin: bool = True) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        cookie = request.headers.get("cookie", "")
        bearer = request.headers.get("authorization", "").removeprefix("Bearer ")
        allowed = (COMPANY_A, COMPANY_B) if admin else ACCESS.get(cookie, ())
        if method in ("POST", "DELETE"):
            if not trusted_origin or request.headers.get("origin") != GATEWAY:
                return httpx.Response(403, json=CSRF)
        if method == "GET" and path.startswith("/api/companies/"):
            company = path.split("/")[3]
            if bearer.startswith("pcp_"):
                return httpx.Response(200, json={"agents": []} if wrapped else [])
            if company not in allowed:
                return httpx.Response(403, json={"error": "User does not have access to this company"})
            agents = [a for a in AGENTS.values() if a["companyId"] == company]
            return httpx.Response(200, json={"agents": agents} if wrapped else agents)
        if method == "POST" and path.endswith("/keys"):
            agent = AGENTS.get(path.split("/")[3])
            if agent is None:
                return httpx.Response(404, json={"error": "not found"})
            if enforce_keys and agent["companyId"] not in allowed:
                return httpx.Response(403, json={"error": "User does not have access to this company"})
            return httpx.Response(201, json={"id": "key-1", "name": "hopscope-scan", "key": MINTED})
        if method == "DELETE" and "/keys/" in path:
            return httpx.Response(403 if revoke_fails else 204)
        return httpx.Response(404, json={"error": "no such route"})

    return httpx.MockTransport(handle)


def _tenants() -> list:
    return [Credential("att", "session=att", (COMPANY_A,)), Credential("vic", "session=vic", (COMPANY_B,))]


def _scan(transport: httpx.MockTransport):
    return scan_cross_tenant(GATEWAY, _tenants(), profile=PAPERCLIP, transport=transport)


def test_the_vulnerable_build_is_a_finding_whose_key_reaches_the_other_company() -> None:
    result = _scan(_board(enforce_keys=False))
    assert [p.verdict for p in result.probes] == ["finding", "finding"]
    assert {p.impact for p in result.probes} == {"confirmed"}
    assert [f.rule for f in result.findings] == ["HSS006", "HSS006"]
    assert result_to_dict(result)["profile"] == "paperclip"


def test_the_fixed_build_is_clean() -> None:
    result = _scan(_board(enforce_keys=True))
    assert result.findings == ()
    assert {p.verdict for p in result.probes} == {"clean"}
    assert all(p.status == 403 for p in result.probes)


def test_a_credential_that_is_not_scoped_is_inconclusive() -> None:
    result = _scan(_board(enforce_keys=False, admin=True))
    assert result.findings == ()
    assert {p.verdict for p in result.probes} == {"inconclusive"}
    assert all("on the control route" in p.why for p in result.probes)


def test_a_csrf_refusal_is_never_reported_as_clean() -> None:
    result = _scan(_board(enforce_keys=True, trusted_origin=False))
    assert result.findings == ()
    assert {p.verdict for p in result.probes} == {"inconclusive"}
    assert all(p.status is None for p in result.probes)


def test_a_key_that_could_not_be_revoked_is_an_error() -> None:
    result = _scan(_board(enforce_keys=False, revoke_fails=True))
    assert {p.verdict for p in result.probes} == {"finding"}
    assert any("probe" in e.reason and "still live" in e.reason for e in result.errors)


def test_agents_are_read_when_the_route_wraps_them() -> None:
    result = _scan(_board(enforce_keys=False, wrapped=True))
    assert {a.name for a in result.agents} == {"att-agent", "victim-agent"}
    assert [p.verdict for p in result.probes] == ["finding", "finding"]


def test_a_control_key_that_could_not_be_revoked_is_an_error() -> None:
    result = _scan(_board(enforce_keys=True, revoke_fails=True))
    assert result.findings == ()
    assert any("control" in e.reason and "still live" in e.reason for e in result.errors)
