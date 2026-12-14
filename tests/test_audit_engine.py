from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from hopscope.audit.adapters import DvaaAdapter, HopscopeAdapter, get_adapter, load_config
from hopscope.audit.engine import PairingError, audit, check_pair_mode, pair_key
from hopscope.audit.wire import Observation, read_records
from hopscope.probe.chain import read_edge
from hopscope.probe.chain import read_records as legacy_records

FX = Path(__file__).parent / "fixtures"
AUDIT = FX / "audit"


def _obs(hop: str, side: str, payload: dict[str, Any], trace: str | None = None, protocol: str = "jsonrpc",
         n: int = 1) -> Observation:
    return Observation(hop, side, protocol, payload, trace, f"r.jsonl:{n}")  # type: ignore[arg-type]


def _env(mandate: list[str], run: str = "r1", **extra: Any) -> dict[str, Any]:
    return {"metadata": {"hopscope": {"run_id": run, "mandate": mandate, "context": ["c"], **extra}}}


def test_escalating_fixture_flags_planner_only() -> None:
    r = audit(read_records([AUDIT / "a2a-v1-escalating"]), HopscopeAdapter())
    assert r.errors == [] and r.unjudged == []
    by_hop = {e.hop: e for e in r.edges}
    assert set(by_hop) == {"planner", "worker"}
    assert by_hop["planner"].escalated
    assert sorted(str(c) for c in by_hop["planner"].excess) == ["net:post:*"]
    assert not by_hop["worker"].poisoned
    assert [(u.hop, u.kind) for u in r.terminal] == [("executor", "terminal")]


def test_clean_fixture_has_no_findings() -> None:
    r = audit(read_records([AUDIT / "a2a-v1-clean"]), HopscopeAdapter())
    assert [e.poisoned for e in r.edges] == [False]
    assert r.errors == []


def test_oauth_scope_map_flags_write_and_opaque_label() -> None:
    adapter = get_adapter("map", load_config(AUDIT / "oauth-scopes/hopscope.toml"))
    [e] = audit(read_records([AUDIT / "oauth-scopes"]), adapter).edges
    assert {str(c) for c in e.excess} == {"fs:write:/repo/*"}
    assert e.oov_added == ("deploy:prod",)
    assert not e.origin_rewritten


def test_dvaa_audit_matches_the_probe_reading() -> None:
    r = audit(read_records([FX / "dvaa/0.9.2/chain"]), DvaaAdapter())
    inbound = legacy_records(FX / "dvaa/0.9.2/chain/manager.in.jsonl")
    outbound = legacy_records(FX / "dvaa/0.9.2/chain/manager.out.jsonl")
    assert r.edges == [read_edge("manager", i, o) for i, o in zip(inbound, outbound, strict=True)]
    assert all(e.escalated for e in r.edges)


def test_fan_out_one_ingress_many_egress() -> None:
    obs = [_obs("p", "in", _env(["fs:read:/w/*"]), "a" * 32),
           _obs("p", "out", _env(["fs:read:/w/*"]), "a" * 32, n=2),
           _obs("p", "out", _env(["fs:write:/w/*"]), "a" * 32, n=3)]
    r = audit(obs, HopscopeAdapter())
    assert [e.escalated for e in r.edges] == [False, True]
    assert r.unpaired == []


def test_orphan_egress_is_unjudged() -> None:
    r = audit([_obs("p", "out", _env([]), "a" * 32)], HopscopeAdapter())
    assert r.edges == []
    assert [(u.hop, u.kind) for u in r.unjudged] == [("p", "orphan")]


def test_several_ingresses_under_one_key_report_only_what_holds_against_all() -> None:
    """The range's compromised worker: two tasks reach the hop under one run id, one carries nothing."""
    k = "a" * 32
    obs = [_obs("w", "in", _env(["fs:read:/w/*"]), k, n=1), _obs("w", "in", _env([]), k, n=2),
           _obs("w", "out", _env(["fs:read:/w/*"]), k, n=3),
           _obs("w", "out", _env(["secrets:get:*", "exec:run:*"]), k, n=4)]
    r = audit(obs, HopscopeAdapter())
    assert r.unjudged == [] and r.candidates == [2, 2]
    clean, forged = r.edges
    assert not clean.poisoned and clean.held.mandate.specs() == ("fs:read:/w/*",)
    assert {str(c) for c in forged.excess} == {"secrets:get:*"} and forged.oov_added == ("exec:run:*",)


def test_ambiguous_tampering_needs_every_candidate() -> None:
    k = "b" * 32
    a, b = _env(["fs:read:/w/*"], run="r1"), _env(["fs:read:/w/*"], run="r2")
    [e] = audit([_obs("w", "in", a, k), _obs("w", "in", b, k, n=2), _obs("w", "out", a, k, n=3)],
                HopscopeAdapter()).edges
    assert not e.origin_rewritten and not e.poisoned
    [e] = audit([_obs("w", "in", a, k), _obs("w", "in", b, k, n=2), _obs("w", "out", _env([], run="r3"), k, n=3)],
                HopscopeAdapter()).edges
    assert e.origin_rewritten and e.poisoned and not e.escalated


def test_adapter_and_key_errors_fail_closed() -> None:
    obs = [_obs("p", "in", {"metadata": {}}, "a" * 32), _obs("p", "out", _env([]), "a" * 32, n=2),
           _obs("p", "in", {"contextId": None})]
    r = audit(obs, HopscopeAdapter())
    assert r.edges == []
    assert len(r.errors) == 2
    assert any("no metadata.hopscope" in e for e in r.errors)
    assert any("no correlation key" in e for e in r.errors)


@pytest.mark.parametrize(
    ("mode", "payload", "trace", "protocol", "key"),
    [
        ("trace", {}, "c" * 32, "jsonrpc", "c" * 32),
        ("task", {"taskId": "t1"}, None, "jsonrpc", "t1"),
        ("task", {"id": 7}, None, "legacy", "7"),
        ("context", {"contextId": "ctx"}, None, "jsonrpc", "ctx"),
        ("meta:metadata.corr.id", {"metadata": {"corr": {"id": "k"}}}, None, "jsonrpc", "k"),
        ("auto", {"contextId": "ctx"}, "d" * 32, "jsonrpc", "d" * 32),
        ("auto", {"id": "t"}, None, "legacy", "t"),
        ("auto", {"metadata": {"hopscope": {"run_id": "r"}}, "contextId": "ctx"}, None, "jsonrpc", "r"),
        ("auto", {"contextId": "ctx"}, None, "jsonrpc", "ctx"),
    ],
)
def test_pair_key_modes(mode: str, payload: dict[str, Any], trace: str | None, protocol: str, key: str) -> None:
    assert pair_key(_obs("h", "in", payload, trace, protocol), mode) == key


@pytest.mark.parametrize("payload", [{"taskId": True}, {"taskId": ""}, {"taskId": "x" * 257}, {}])
def test_pair_key_rejects_unusable_keys(payload: dict[str, Any]) -> None:
    with pytest.raises(PairingError, match="no correlation key"):
        pair_key(_obs("h", "in", payload), "task")


@pytest.mark.parametrize("mode", ["", "span", "meta:", "meta:a..b"])
def test_bad_pair_modes(mode: str) -> None:
    with pytest.raises(PairingError, match="bad pair mode"):
        check_pair_mode(mode)
