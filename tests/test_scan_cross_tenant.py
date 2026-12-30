"""The cross-tenant scan against a gateway that is made to answer like a vulnerable or a fixed one."""

from __future__ import annotations

import base64
import json

import httpx
import pytest

from hopscope.scan.cross_tenant import (format_report, result_to_dict, scan_cross_tenant, tenant,
                                        token_teams)
from hopscope.targets import TargetRefused

TEAM_A = "a" * 32
TEAM_B = "b" * 32
AGENTS = [
    {"id": "1" * 32, "name": "a-agent", "teamId": TEAM_A, "visibility": "team", "description": "one"},
    {"id": "2" * 32, "name": "b-agent", "teamId": TEAM_B, "visibility": "team", "description": "two"},
]
GATEWAY = "http://127.0.0.1:4444"


def _token(*teams: str) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"teams": list(teams)}).encode()).rstrip(b"=").decode()
    return f"header.{payload}.signature"


def _gateway(*, enforce: bool, may_mutate: bool = True, log: list | None = None) -> httpx.MockTransport:
    """A gateway that enforces the token's team scope on mutation, or one that ignores it."""

    def handle(request: httpx.Request) -> httpx.Response:
        if log is not None:
            log.append((request.method, request.url.path))
        teams = token_teams(request.headers.get("authorization", "").removeprefix("Bearer "))
        path = request.url.path
        if request.method == "GET" and path == "/v1/a2a":
            return httpx.Response(200, json=AGENTS)
        if request.method == "PUT" and path.startswith("/v1/a2a/"):
            agent = next((a for a in AGENTS if a["id"] == path.rsplit("/", 1)[-1]), None)
            if agent is None:
                return httpx.Response(404, json={"detail": "A2A Agent not found"})
            if not may_mutate:
                return httpx.Response(403, json={"detail": "Only the owner can update this agent"})
            if enforce and agent["teamId"] not in teams:
                return httpx.Response(403, json={"detail": "Access denied"})
            return httpx.Response(200, json=agent)
        return httpx.Response(404, json={"detail": "no such route"})

    return httpx.MockTransport(handle)


def _tenants() -> list:
    return [tenant("tenant-a", _token(TEAM_A)), tenant("tenant-b", _token(TEAM_B))]


def test_teams_come_from_the_token_claim() -> None:
    assert token_teams(_token("x", "y")) == ("x", "y")
    assert token_teams("not-a-jwt") == ()
    assert token_teams("header.@@@.signature") == ()


def test_gateway_that_ignores_scope_is_a_finding() -> None:
    result = scan_cross_tenant(GATEWAY, _tenants(), transport=_gateway(enforce=False))
    assert [f.rule for f in result.findings] == ["HSS006", "HSS006"]
    assert all(f.severity.label == "high" for f in result.findings)
    assert {p.verdict for p in result.probes} == {"finding"}
    assert all(p.status == 200 for p in result.probes)


def test_gateway_that_enforces_scope_is_clean() -> None:
    result = scan_cross_tenant(GATEWAY, _tenants(), transport=_gateway(enforce=True))
    assert result.findings == ()
    assert {p.verdict for p in result.probes} == {"clean"}
    assert all(p.status == 403 for p in result.probes)


def test_a_token_that_fails_its_own_control_is_inconclusive_and_probes_nothing() -> None:
    log: list = []
    result = scan_cross_tenant(GATEWAY, _tenants(), transport=_gateway(enforce=True, may_mutate=False, log=log))
    assert result.findings == ()
    assert {p.verdict for p in result.probes} == {"inconclusive"}
    assert all(p.status is None for p in result.probes)
    assert len([entry for entry in log if entry[0] == "PUT"]) == 2


def test_inconclusive_is_not_reported_as_clean() -> None:
    result = scan_cross_tenant(GATEWAY, _tenants(), transport=_gateway(enforce=True, may_mutate=False))
    text = format_report(result)
    assert "2 inconclusive" in text
    assert "not a clean result" in text


def test_the_token_is_never_written_down() -> None:
    secret = _token(TEAM_A)
    result = scan_cross_tenant(GATEWAY, [tenant("tenant-a", secret), tenant("tenant-b", _token(TEAM_B))],
                               transport=_gateway(enforce=False))
    assert secret not in json.dumps(result_to_dict(result))
    assert secret not in format_report(result)


def test_an_unscoped_token_is_not_probed() -> None:
    result = scan_cross_tenant(GATEWAY, [tenant("wide", _token()), tenant("tenant-b", _token(TEAM_B))],
                               transport=_gateway(enforce=False))
    assert [p.tenant for p in result.probes] == ["tenant-b"]
    assert any("no team scope" in e.reason for e in result.errors)


def test_a_remote_gateway_is_refused_unless_asked_for() -> None:
    with pytest.raises(TargetRefused):
        scan_cross_tenant("http://example.com", _tenants(), transport=_gateway(enforce=False))
