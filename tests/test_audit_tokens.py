"""Signed delegation tokens next to the claim: AAT, draft-asor DT and the range's own A2 token."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

import tokenkit as k
from hopscope.audit.adapters import AdapterError, HopscopeAdapter
from hopscope.audit.engine import audit
from hopscope.audit.report import failed, summary, to_dict, to_junit, token_sarif_results
from hopscope.audit.tokens import KeySet, TokenReader, aat_subsumes, judge, parse_jws, scope_covers
from hopscope.audit.wire import read_records
from hopscope.cli import main
from hopscope.range.demo import run_demo
from hopscope.range.scenarios import SCENARIOS
from hopscope.schemas import load

FIXTURE = Path(__file__).parent / "fixtures/audit/aat-chain"
LABELS = {t: tuple(v) for t, v in k.LABELS.items()}


def _reader(fmt: str = "aat", *, keys: bool = True, field: str | None = None) -> TokenReader:
    cfg: dict[str, Any] = {"format": fmt, "labels": k.LABELS}
    if field:
        cfg["field"] = field
    r = TokenReader.from_config(cfg)
    assert r is not None
    return TokenReader(r.format, r.field, r.labels, r.unknown, KeySet(k.jwks("issuer")) if keys else None)


def _audit(tmp_path: Path, records: list[tuple[str, str, dict[str, Any]]], reader: TokenReader):
    return audit(read_records([k.write(tmp_path, records)]), HopscopeAdapter(), tokens=reader)


def _pres(*chain: str) -> dict[str, Any]:
    return {"aat_chain": list(chain)}


# ---- committed fixture ------------------------------------------------------------------------


def test_fixture_is_what_tokenkit_writes(tmp_path: Path) -> None:
    k.write(tmp_path, k.aat_example())
    for f in sorted(tmp_path.glob("*.jsonl")):
        assert (FIXTURE / f.name).read_text(encoding="utf-8") == f.read_text(encoding="utf-8"), f.name
    assert json.loads((FIXTURE / "jwks.json").read_text()) == k.jwks("issuer")


def test_fixture_from_the_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out, sarif, junit = tmp_path / "a.json", tmp_path / "a.sarif", tmp_path / "a.xml"
    rc = main(["audit", str(FIXTURE), "--config", str(FIXTURE / "hopscope.toml"),
               "--json", str(out), "--sarif", str(sarif), "--junit", str(junit)])
    assert rc == 1
    text = capsys.readouterr().out
    assert "1 token escalated (HSC006), 1 claim beyond token (HSC007)" in text
    assert "token worker" in text and "adds deploy" in text and "claim beyond token: secrets:get:*" in text
    doc = json.loads(out.read_text())
    jsonschema.validate(doc, load("audit-v1"))
    assert doc["token"] == "aat"
    tokens = {e["hop"]: e["token"] for e in doc["edges"]}
    assert tokens["orchestrator"]["rules"] == tokens["planner"]["rules"] == []
    assert tokens["planner"]["granted"]["verified"] is True and tokens["planner"]["granted"]["depth"] == 2
    w = tokens["worker"]
    assert w["rules"] == ["HSC006", "HSC007"] and w["added"] == ["deploy"] and w["chain"] == []
    assert w["excess"] == ["net:post:deploy.example.test"] and w["widened"] == ["search.limit: range not narrowed by range"]
    results = json.loads(sarif.read_text())["runs"][0]["results"]
    assert sorted(r["ruleId"] for r in results) == ["HSC004", "HSC006", "HSC007"]
    assert {r["level"] for r in results if r["ruleId"] == "HSC006"} == {"error"}
    assert 'type="HSC006"' in junit.read_text()


def test_fixture_without_keys_is_unverified(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    out = tmp_path / "a.json"
    assert main(["audit", str(FIXTURE), "--adapter", "hopscope", "--token", "aat", "--json", str(out)]) == 1
    doc = json.loads(out.read_text())
    assert {e["token"]["granted"]["verified"] for e in doc["edges"]} == {None}
    worker = doc["edges"][2]["token"]
    assert worker["added"] == ["deploy"] and worker["claim_beyond"] == ["net:fetch:search.example.test", "secrets:get:*"]


# ---- AAT derivation ---------------------------------------------------------------------------


def _derive(tools: dict[str, Any], **kw: Any) -> tuple[str, str]:
    root = k.aat("planner", {**k.READ, **k.SEARCH})
    return root, k.aat("worker", tools, parent=root, parent_holder="planner", depth=kw.pop("depth", 1), **kw)


def _edge(tmp_path: Path, root: str, child: str | None, *, claim: list[str] | None = None,
          chain: list[str] | None = None, keys: bool = True):
    held = ["fs:read:/repo/*", "net:fetch:search.example.test"]
    pres = None if child is None else _pres(*(chain if chain is not None else [root, child]))
    r = _audit(tmp_path, [("planner", "in", k.message(1, held, "aat", _pres(root))),
                          ("planner", "out", k.message(2, claim or held, "aat" if pres else None, pres))],
               _reader(keys=keys))
    assert r.errors == []
    [t] = r.tokens
    return t


def test_correct_attenuation_is_clean(tmp_path: Path) -> None:
    root, child = _derive({"read_file": {"path": {"constraint_type": "exact", "value": "/repo/README.md"}}})
    t = _edge(tmp_path, root, child, claim=["fs:read:/repo/*"])
    assert t.rules == () and t.granted is not None and t.granted.verified is True


@pytest.mark.parametrize(("tools", "kw", "expect"), [
    ({**k.READ, **k.SEARCH, "deploy": {}}, {}, "added"),
    ({"search": {"query": {"constraint_type": "wildcard"}, "limit": {"constraint_type": "range", "max": 500}}},
     {}, "widened"),
    ({"search": {"query": {"constraint_type": "wildcard"}}}, {}, "widened"),
    ({**k.SEARCH}, {"depth": 2}, "chain"),
    ({**k.SEARCH}, {"exp": k.T0 + 99_999}, "chain"),
    ({**k.SEARCH}, {"iat": k.T0 - 1}, "chain"),
    ({**k.SEARCH}, {"del_max_depth": 9}, "chain"),
    ({**k.SEARCH}, {"par_hash": "x"}, "chain"),
    ({**k.SEARCH}, {"iss": "https://other.example.test"}, "chain"),
])
def test_aat_escalations(tmp_path: Path, tools: dict[str, Any], kw: dict[str, Any], expect: str) -> None:
    root, child = _derive(tools, **{"max_depth": 4, **kw} if "del_max_depth" not in kw else kw)
    t = _edge(tmp_path, root, child)
    assert t.rule == "HSC006" and getattr(t, expect), t


def test_forwarding_the_held_token_is_not_derivation(tmp_path: Path) -> None:
    root, _ = _derive(k.SEARCH)
    t = _edge(tmp_path, root, root, chain=[root])
    assert t.rule == "HSC006" and "forwarded the token it holds" in t.chain[0]


def test_chain_must_extend_what_was_held(tmp_path: Path) -> None:
    root, child = _derive(k.SEARCH)
    other = k.aat("planner", k.SEARCH, jti="forged-root")
    t = _edge(tmp_path, root, child, chain=[other, child])
    assert any("does not extend" in c for c in t.chain)


def test_tampered_signature_is_escalation_only_with_keys(tmp_path: Path) -> None:
    root, child = _derive(k.SEARCH)
    h, p, s = child.split(".")
    claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    claims["authorization_details"][0]["tools"]["deploy"] = {}
    forged = ".".join([h, k.b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()), s])
    t = _edge(tmp_path, root, forged)
    assert "signature does not verify" in t.chain[0] and t.added == ("deploy",)
    t2 = _edge(tmp_path / "nokeys", root, forged, keys=False)
    assert t2.granted is not None and t2.granted.verified is None and not t2.chain


def test_dropped_token_leaves_the_claim_beyond(tmp_path: Path) -> None:
    root, _ = _derive(k.SEARCH)
    t = _edge(tmp_path, root, None, claim=["net:fetch:search.example.test"])
    assert t.rules == ("HSC007",) and t.claim_beyond == ("net:fetch:search.example.test",)


def test_claim_within_token_with_unmapped_tool_is_oov(tmp_path: Path) -> None:
    root, child = _derive({**k.SEARCH})
    t = _edge(tmp_path, root, child, claim=["net:fetch:search.example.test", "made-up-label"])
    assert t.claim_beyond == ("oov:made-up-label",)


def test_minted_token_without_a_held_one_is_unanchored(tmp_path: Path) -> None:
    root, child = _derive(k.SEARCH)
    held = ["net:fetch:search.example.test"]
    r = _audit(tmp_path, [("planner", "in", k.message(1, held)),
                          ("planner", "out", k.message(2, held, "aat", _pres(root, child)))], _reader())
    [t] = r.tokens
    assert t.rule == "HSC006" and "held no token" in t.chain[-1]


def test_fan_out_reports_only_what_holds_against_every_candidate(tmp_path: Path) -> None:
    wide = k.aat("planner", {**k.READ, **k.SEARCH})
    narrow = k.aat("planner", k.SEARCH, jti="narrow")
    child = k.aat("worker", {**k.READ}, parent=wide, parent_holder="planner", depth=1)
    held = ["net:fetch:search.example.test"]
    r = _audit(tmp_path, [("planner", "in", k.message(1, held, "aat", _pres(wide))),
                          ("planner", "in", k.message(2, held, "aat", _pres(narrow))),
                          ("planner", "out", k.message(3, ["fs:read:/repo/*"], "aat", _pres(wide, child)))], _reader())
    [t] = r.tokens
    assert r.candidates == [2] and t.rules == () and t.held is not None and t.held.chain[0].compact == wide


@pytest.mark.parametrize("bad", [
    "not-a-jws", "a.b", {"aat_chain": "x"}, {"aat_chain": []}, {"chain": []},
    {"aat_chain": ["eyJhIjoxfQ.eyJiIjoxfQ.sig"]},
])
def test_malformed_tokens_fail_closed(tmp_path: Path, bad: object) -> None:
    held = ["net:fetch:search.example.test"]
    r = _audit(tmp_path, [("planner", "in", k.message(1, held, "aat", bad)),
                          ("planner", "out", k.message(2, held))], _reader())
    assert r.errors and r.edges == []


def test_aat_leaf_needs_its_typ_and_one_detail(tmp_path: Path) -> None:
    bad_typ = k.sign({"alg": "Ed25519", "typ": "JWT"}, {"authorization_details": []}, "issuer")
    two = k.sign({"alg": "Ed25519", "typ": "aat+jwt"}, {"authorization_details": [
        {"type": "attenuating_agent_token", "tools": {}}, {"type": "attenuating_agent_token", "tools": {}}]}, "issuer")
    for tok in (bad_typ, two):
        with pytest.raises(AdapterError):
            _reader().read(read_records([k.write(tmp_path, [("p", "in", k.message(1, [], "aat", _pres(tok)))])])[0])


# ---- constraint subsumption (draft-niyikiza-02 Table 4) ---------------------------------------


def C(t: str, **kw: Any) -> dict[str, Any]:  # noqa: N802
    return {"constraint_type": t, **kw}


@pytest.mark.parametrize(("parent", "child", "ok"), [
    (C("wildcard"), C("exact", value=1), True),
    (C("exact", value="a"), C("exact", value="a"), True),
    (C("exact", value="a"), C("one_of", values=["a"]), False),
    (C("range", max=100), C("range", max=20), True),
    (C("range", max=100), C("range", max=200), False),
    (C("range", max=100), C("range", min=0), False),
    (C("range", min=0, max=10), C("exact", value=10), True),
    (C("range", min=0, max=10, max_inclusive=False), C("exact", value=10), False),
    (C("range", max=10, max_inclusive=False), C("range", max=10), False),
    (C("range", max=10), C("range", max=10, max_inclusive=False), True),
    (C("range", max=10), C("exact", value=True), False),
    (C("one_of", values=["a", "b"]), C("one_of", values=["a"]), True),
    (C("one_of", values=["a", "b"]), C("one_of", values=[]), False),
    (C("one_of", values=["a", "b"]), C("exact", value="b"), True),
    (C("one_of", values=["a"]), C("not_one_of", excluded=["b"]), False),
    (C("not_one_of", excluded=["x"]), C("not_one_of", excluded=["x", "y"]), True),
    (C("not_one_of", excluded=["x", "y"]), C("not_one_of", excluded=["x"]), False),
    (C("contains", required=["a"]), C("contains", required=["a", "b"]), True),
    (C("subset", allowed=["a", "b"]), C("subset", allowed=["a"]), True),
    (C("subset", allowed=["a"]), C("subset", allowed=["a", "b"]), False),
    (C("all", constraints=[C("range", max=10), C("range", min=0)]),
     C("all", constraints=[C("range", max=5), C("range", min=1), C("exact", value=3)]), True),
    (C("all", constraints=[C("range", max=10), C("range", min=0)]), C("range", max=5), False),
    (C("any", constraints=[C("exact", value=1), C("exact", value=2)]), C("exact", value=2), True),
    (C("any", constraints=[C("exact", value=1)]), C("any", constraints=[C("exact", value=1), C("exact", value=3)]),
     False),
    (C("all", constraints=[]), C("exact", value=1), False),
    (C("nonsense"), C("exact", value=1), False),
])
def test_aat_subsumption(parent: dict[str, Any], child: dict[str, Any], ok: bool) -> None:
    assert aat_subsumes(parent, child) is ok


# ---- draft-asor Delegation Tokens -------------------------------------------------------------


def _dt_edge(tmp_path: Path, parent: str, child: str | list[str] | None, claim: list[str] | None = None):
    held = ["fs:read:/repo/*"]
    out = k.message(2, claim or held, *(("delegation_token", child) if child is not None else ()))
    r = _audit(tmp_path, [("planner", "in", k.message(1, held, "delegation_token", parent)), ("planner", "out", out)],
               TokenReader.from_config({"format": "dt", "labels": {"repo.read": ["fs:read:/repo/*"],
                                                                     "repo.write": ["fs:write:/repo/*"]}}))
    assert r.errors == []
    [t] = r.tokens
    return t


MAX = {"key": "max_rows", "max": 5000}
PREFIX = {"key": "path", "prefix": "/repo/"}


def test_dt_attenuation_is_clean(tmp_path: Path) -> None:
    root = k.dt("planner", ["repo.*"], [MAX, PREFIX])
    child = k.dt("worker", ["repo.read"], [{"key": "max_rows", "max": 10}, {"key": "path", "prefix": "/repo/docs/"},
                                          {"key": "extra", "one_of": ["a"]}], parent=root, depth=1)
    t = _dt_edge(tmp_path, root, [root, child], claim=["fs:read:/repo/*"])
    assert t.rules == () and t.granted is not None and t.granted.authority.mandate.specs() == ("fs:read:/repo/*",)


@pytest.mark.parametrize(("scopes", "cons", "kw", "expect"), [
    (["repo.read", "admin"], [MAX], {}, "added"),
    (["repo.*"], [{"key": "max_rows", "max": 9000}], {}, "widened"),
    (["repo.read"], [], {}, "widened"),
    (["repo.read"], [{"key": "max_rows", "min": 1}], {}, "widened"),
    (["repo.read"], [MAX], {"sub": "mallory"}, "chain"),
    (["repo.read"], [MAX], {"depth": 3}, "chain"),
    (["repo.read"], [MAX], {"exp": k.T0 + 99_999}, "chain"),
    (["repo.read"], [MAX], {"del_max_depth": 9}, "chain"),
])
def test_dt_escalations(tmp_path: Path, scopes: list[str], cons: list[dict[str, Any]], kw: dict[str, Any],
                        expect: str) -> None:
    root = k.dt("planner", ["repo.*"], [MAX])
    child = k.dt("worker", scopes, cons, parent=root, depth=kw.pop("depth", 1), **kw)
    t = _dt_edge(tmp_path, root, child)
    assert t.rule == "HSC006" and getattr(t, expect), t


@pytest.mark.parametrize(("parent", "child", "ok"), [
    ("crm.read", "crm.read", True), ("crm.*", "crm.read", True), ("crm.*", "crm.x.*", True),
    ("crm.*", "crm", False), ("crm.*", "crmx.read", False), ("crm.read", "crm.*", False),
    ("User.*", "User.Read", False), ("User.Read", "User.Read", True), ("openid", "openid", True),
    ("*", "crm.read", False),
])
def test_scope_covering(parent: str, child: str, ok: bool) -> None:
    assert scope_covers(parent, child) is ok


@pytest.mark.parametrize("detail", [
    {"type": "agent_delegation", "scopes": ["a"], "actions": ["x"]},
    {"type": "agent_delegation", "scopes": ["a"], "constraints": [{"key": "k", "max": 1, "min": 0}]},
    {"type": "agent_delegation", "scopes": ["a"], "constraints": [{"key": "k", "max": 1}, {"key": "k", "max": 2}]},
    {"type": "agent_delegation", "scopes": ["a"], "constraints": [{"key": "k", "huge": 1}]},
])
def test_dt_detail_is_strict(tmp_path: Path, detail: dict[str, Any]) -> None:
    tok = k.sign({"alg": "Ed25519", "typ": "application/at+jwt"}, {"authorization_details": [detail]}, "issuer")
    obs = read_records([k.write(tmp_path, [("p", "in", k.message(1, [], "delegation_token", tok))])])[0]
    with pytest.raises(AdapterError):
        TokenReader.from_config({"format": "dt"}).read(obs)  # type: ignore[union-attr]


# ---- the range's own A2 token -----------------------------------------------------------------


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_range_a2_tokens_agree_with_the_range(tmp_path: Path, scenario: str) -> None:
    run = asyncio.run(run_demo("a2a", level="A2", scenario=scenario, record=tmp_path))
    reader = TokenReader.from_config({"format": "hopscope"})
    r = audit(read_records([tmp_path]), HopscopeAdapter(), tokens=reader)
    assert r.errors == [] and r.unjudged == []
    compromised = SCENARIOS[scenario].compromised
    for e, t in zip(r.edges, r.tokens, strict=True):
        assert not t.added and not t.excess, "the A2 issuer never widens a token"
        assert bool(t.chain) == (e.hop in compromised), (e.hop, t.chain)
    beyond = {e.hop for e, t in zip(r.edges, r.tokens, strict=True) if t.claim_beyond}
    assert beyond == {h.sender for h in run.hops if h.excess}, "at A2 a claim beyond the token is the range's excess"


def test_range_compromised_worker_from_the_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo", "--transport", "a2a", "--scenario", "compromised-worker", "--level", "A2",
                 "--record", str(tmp_path)]) == 0
    capsys.readouterr()
    assert main(["audit", str(tmp_path), "--token", "hopscope", "--pair-by", "trace"]) == 1
    out = capsys.readouterr().out
    assert "token worker" in out and "forwarded the token it holds" in out and "HSC006+HSC007" in out


# ---- gate, outputs, config --------------------------------------------------------------------


def test_gate_levels(tmp_path: Path) -> None:
    root, _ = _derive(k.SEARCH)
    held = ["net:fetch:search.example.test"]
    only_beyond = _audit(tmp_path, [("planner", "in", k.message(1, held, "aat", _pres(root))),
                                    ("planner", "out", k.message(2, held))], _reader())
    assert summary(only_beyond)["claim_beyond_token"] == 1
    assert not failed(only_beyond, fail_on="HSC004", require_complete=False)
    assert failed(only_beyond, fail_on="HSC005", require_complete=False)
    assert not failed(only_beyond, fail_on="none", require_complete=False)
    assert token_sarif_results(only_beyond, target="t")[0]["ruleId"] == "HSC007"
    assert b'type="HSC007"' in to_junit(only_beyond, target="t")
    doc = to_dict(only_beyond, version="x", adapter="hopscope", pair_by="auto", target="t")
    jsonschema.validate(doc, load("audit-v1"))


def test_without_a_token_format_nothing_changes() -> None:
    r = audit(read_records([FIXTURE]), HopscopeAdapter())
    doc = to_dict(r, version="x", adapter="hopscope", pair_by="auto", target="t")
    assert doc["token"] is None and {e["token"] for e in doc["edges"]} == {None}
    assert token_sarif_results(r, target="t") == []


@pytest.mark.parametrize(("cfg", "err"), [
    ({"format": "jwt"}, "token format"),
    ({"format": "aat", "unknown": "drop"}, "unknown"),
    ({"format": "aat", "field": ""}, "dotted path"),
    ({"format": "hopscope", "keys": "k.json"}, "aat and dt"),
    ({"format": "aat", "keys": 3}, "JWKS path"),
    ({"format": "aat", "labels": {"x": "nope"}}, "label"),
])
def test_bad_token_config(cfg: dict[str, Any], err: str) -> None:
    with pytest.raises(AdapterError, match=err):
        TokenReader.from_config(cfg)


@pytest.mark.parametrize("jwks", [{}, {"keys": []}, {"keys": [{"kty": "RSA"}]},
                                  {"keys": [{**k.jwk("issuer"), "d": "secret"}]}])
def test_jwks_must_be_public_ed25519(jwks: dict[str, Any]) -> None:
    with pytest.raises(AdapterError):
        KeySet(jwks)


def test_cli_token_errors_exit_4(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", str(FIXTURE), "--token", "hopscope", "--token-keys", str(FIXTURE / "jwks.json")]) == 4
    assert main(["audit", str(FIXTURE), "--token", "aat", "--token-keys", str(tmp_path / "missing.json")]) == 4
    assert "token keys" in capsys.readouterr().err


def test_none_disables_a_configured_format(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", str(FIXTURE), "--config", str(FIXTURE / "hopscope.toml"), "--token", "none"]) == 1
    assert "HSC006" not in capsys.readouterr().out


def test_parse_jws_limits() -> None:
    with pytest.raises(AdapterError, match="at most"):
        parse_jws("a" * 20_000, "x")
    with pytest.raises(AdapterError, match="base64url"):
        parse_jws("a+b.c.d", "x")


def test_judge_without_candidates_is_unanchored() -> None:
    from hopscope.probe.dvaa_perms import PermissionReading
    from hopscope.tools.caps import Mandate

    t = judge("aat", "p", [], None, PermissionReading((), Mandate(), (), ()))
    assert t.rules == ()
