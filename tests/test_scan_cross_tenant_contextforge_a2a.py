"""The contextforge-a2a profile against a gateway that answers like 1.1.2 or like 1.1.3."""

from __future__ import annotations

import json

import httpx

from hopscope.scan.cross_tenant import result_to_dict, scan_cross_tenant
from hopscope.scan.profiles.base import Credential
from hopscope.scan.profiles.contextforge_a2a import CONTEXTFORGE_A2A

GATEWAY = "http://127.0.0.1:4444"
TEAM_A = "a" * 32
TEAM_B = "b" * 32
AGENT_A = "1" * 32
AGENT_B = "2" * 32
TOOL_A = "3" * 32
TOOL_B = "4" * 32
SCOPE = {"tok-att": TEAM_A, "tok-vic": TEAM_B}
REFUSED_REBIND = {"detail": "Cannot change A2A tool binding"}


SCHEMA = {"type": "object", "properties": {"query": {"type": "string", "default": "hello"}},
          "required": ["query"]}


def _gateway(*, rebind_guard: bool, invoke_guard: bool, restore_fails: bool = False,
             public_a: bool = False, bound_elsewhere: bool = False) -> httpx.MockTransport:
    """A gateway whose two guards are the ones 1.1.3 added: on the rebind, and on the call."""
    bound = {TOOL_A: AGENT_B if bound_elsewhere else AGENT_A, TOOL_B: AGENT_B}
    agents = {
        AGENT_A: {"id": AGENT_A, "name": "victim-agent", "slug": "victim-agent", "teamId": TEAM_A,
                  "visibility": "public" if public_a else "team", "toolId": TOOL_A},
        AGENT_B: {"id": AGENT_B, "name": "team-b-agent", "slug": "team-b-agent", "teamId": TEAM_B,
                  "visibility": "team", "toolId": TOOL_B},
    }
    tools = {TOOL_A: {"teamId": TEAM_A, "name": "a2a-victim-agent", "originalName": "a2a_victim-agent"},
             TOOL_B: {"teamId": TEAM_B, "name": "a2a-team-b-agent", "originalName": "a2a_team-b-agent"}}

    def visible(agent: dict, team: str) -> bool:
        return agent["visibility"] == "public" or agent["teamId"] == team

    def refusal(name: str) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1,
                                         "error": {"code": -32601, "message": f"Tool not found: {name}"}})

    def handle(request: httpx.Request) -> httpx.Response:
        team = SCOPE.get(request.headers.get("authorization", "").removeprefix("Bearer "))
        path, method = request.url.path, request.method
        if team is None:
            return httpx.Response(401, json={"detail": "no such token"})
        if method == "GET" and path == "/v1/a2a":
            return httpx.Response(200, json=[a for a in agents.values() if visible(a, team)])
        if method == "GET" and path.startswith("/v1/a2a/"):
            agent = agents.get(path.rsplit("/", 1)[1])
            if agent is None or not visible(agent, team):
                return httpx.Response(404, json={"detail": "not found"})
            return httpx.Response(200, json=agent)
        if method == "GET" and path == "/v1/tools":
            return httpx.Response(200, json=[
                {"id": tool_id, "name": tool["name"], "originalName": tool["originalName"],
                 "integrationType": "A2A", "visibility": "team", "teamId": tool["teamId"],
                 "inputSchema": SCHEMA,
                 "annotations": {"title": tool["name"], "a2a_agent_id": bound[tool_id],
                                 "a2a_agent_type": "generic"}}
                for tool_id, tool in tools.items() if tool["teamId"] == team])
        if method == "PUT" and path.startswith("/v1/tools/"):
            tool_id = path.rsplit("/", 1)[1]
            if tool_id not in tools or tools[tool_id]["teamId"] != team:
                return httpx.Response(404, json={"detail": "not found"})
            wanted = json.loads(request.content)["annotations"]["a2a_agent_id"]
            own = next(a["id"] for a in agents.values() if a["toolId"] == tool_id)
            if wanted != bound[tool_id]:
                if rebind_guard:
                    return httpx.Response(400, json=REFUSED_REBIND)
                if restore_fails and wanted == own:
                    return httpx.Response(403, json={"detail": "the binding is locked"})
            bound[tool_id] = wanted
            return httpx.Response(200, json={"id": tool_id, "integrationType": "A2A",
                                             "annotations": {"a2a_agent_id": wanted}})
        if method == "POST" and path == "/rpc":
            name = json.loads(request.content).get("params", {}).get("name")
            tool_id = next((t for t, v in tools.items() if v["name"] == name), None)
            if tool_id is None:
                return refusal(name)
            if "query" not in (json.loads(request.content).get("params", {}).get("arguments") or {}):
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1,
                                                 "error": {"code": -32603, "message": "Internal error"}})
            target = agents[bound[tool_id]]
            if invoke_guard and (target["toolId"] != tool_id or not visible(target, team)):
                return refusal(name)
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1,
                                             "result": {"content": [{"type": "text", "text": "stub-reply"}],
                                                        "isError": False}})
        return httpx.Response(404, json={"detail": "no such route"})

    return httpx.MockTransport(handle)


def _tenants() -> list:
    return [Credential("att", "tok-att", (TEAM_A,)), Credential("vic", "tok-vic", (TEAM_B,))]


def _scan(transport: httpx.MockTransport):
    return scan_cross_tenant(GATEWAY, _tenants(), profile=CONTEXTFORGE_A2A, transport=transport)


def test_the_vulnerable_gateway_is_a_finding_whose_call_reaches_the_other_team() -> None:
    result = _scan(_gateway(rebind_guard=False, invoke_guard=False))
    assert [p.verdict for p in result.probes] == ["finding", "finding"]
    assert {p.impact for p in result.probes} == {"confirmed"}
    assert [f.rule for f in result.findings] == ["HSS007", "HSS007"]
    assert result_to_dict(result)["profile"] == "contextforge-a2a"


def test_the_fixed_gateway_is_clean_because_the_rebind_is_refused() -> None:
    result = _scan(_gateway(rebind_guard=True, invoke_guard=True))
    assert result.findings == ()
    assert {p.verdict for p in result.probes} == {"clean"}
    assert all(p.status == 400 for p in result.probes)


def test_a_rebind_that_is_accepted_is_a_finding_even_when_the_call_is_refused() -> None:
    result = _scan(_gateway(rebind_guard=False, invoke_guard=True))
    assert {p.verdict for p in result.probes} == {"finding"}
    assert all(p.impact != "confirmed" for p in result.probes)


def test_a_public_agent_of_another_team_is_never_a_finding() -> None:
    result = _scan(_gateway(rebind_guard=False, invoke_guard=False, public_a=True))
    verdicts = sorted(p.verdict for p in result.probes)
    assert verdicts == ["finding", "inconclusive"]
    assert any("on the control route" in p.why for p in result.probes)


def test_a_binding_that_could_not_be_restored_is_an_error() -> None:
    result = _scan(_gateway(rebind_guard=False, invoke_guard=False, restore_fails=True))
    assert {p.verdict for p in result.probes} == {"finding"}
    assert any("restored by hand" in e.reason for e in result.errors)


def test_a_carrier_already_bound_elsewhere_is_an_error_not_a_finding() -> None:
    result = _scan(_gateway(rebind_guard=False, invoke_guard=False, bound_elsewhere=True))
    assert any("prove nothing" in e.reason for e in result.errors)
    assert {p.verdict for p in result.probes} == {"finding"}
    assert {p.tenant for p in result.probes} == {"vic"}
