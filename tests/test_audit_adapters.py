from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from hopscope.audit.adapters import (
    AdapterError,
    DvaaAdapter,
    HopscopeAdapter,
    MapAdapter,
    get_adapter,
    load_config,
)
from hopscope.audit.wire import Observation


def _obs(payload: dict[str, Any], protocol: str = "jsonrpc") -> Observation:
    return Observation("h", "in", protocol, payload, None, "r.jsonl:1")  # type: ignore[arg-type]


def _msg(hs: dict[str, Any] | None = None, **meta: Any) -> dict[str, Any]:
    md: dict[str, Any] = dict(meta)
    if hs is not None:
        md["hopscope"] = hs
    return {"messageId": "m", "metadata": md}


def test_dvaa_reads_labels_origin_context_hidden() -> None:
    s = DvaaAdapter().read(_obs({"id": "t", "from": "o", "permissions": ["read-only", "execute"],
                                 "context": "c", "_x": 1}, "legacy"))
    assert s.authority.mandate.specs() == ("fs:read:/workspace/*",)
    assert s.authority.oov == ("exec",)
    assert (s.origin, s.context, s.hidden) == ("o", "c", ("_x",))


def test_dvaa_rejects_jsonrpc_and_bad_permissions() -> None:
    with pytest.raises(AdapterError, match="reads legacy records"):
        DvaaAdapter().read(_obs(_msg()))
    with pytest.raises(AdapterError, match=r"r.jsonl:1: DVAA permissions"):
        DvaaAdapter().read(_obs({"permissions": "read-only"}, "legacy"))


def test_hopscope_envelope_specs_are_capabilities_unknown_domains_oov() -> None:
    s = HopscopeAdapter().read(_obs(_msg({"run_id": "r1", "mandate": ["fs:read:/w/*", "net:*", "exec:run:*"],
                                          "context": ["a", "b"], "_note": 1}, _dbg=1)))
    assert s.authority.mandate.specs() == ("fs:read:/w/*", "net:*:*")
    assert s.authority.oov == ("exec:run:*",)
    assert (s.origin, s.context, s.hidden) == ("r1", "a\nb", ("_dbg", "_note"))


def test_hopscope_needs_its_envelope() -> None:
    with pytest.raises(AdapterError, match="no metadata.hopscope"):
        HopscopeAdapter().read(_obs(_msg()))
    with pytest.raises(AdapterError, match="list of strings"):
        HopscopeAdapter().read(_obs(_msg({"mandate": [1]})))


CFG = {
    "field": "metadata.scopes",
    "origin": "metadata.principal",
    "context": "metadata.task",
    "labels": {"repo:read": ["fs:read:/repo/*"], "repo:write": ["fs:read:/repo/*", "fs:write:/repo/*"],
               "web": "net:fetch:*"},
}


def test_map_adapter_oauth_scope_string_and_unknown_labels() -> None:
    a = MapAdapter.from_config(CFG)
    s = a.read(_obs(_msg(scopes="repo:write deploy:prod", principal="alice", task="t")))
    assert s.authority.mandate.specs() == ("fs:read:/repo/*", "fs:write:/repo/*")
    assert s.authority.oov == ("deploy:prod",)
    assert (s.origin, s.context) == ("alice", "t")


def test_map_adapter_ignore_unknown_and_missing_field_is_empty() -> None:
    a = MapAdapter.from_config({**CFG, "unknown": "ignore"})
    s = a.read(_obs(_msg(scopes=["web", "mystery"])))
    assert s.authority.mandate.specs() == ("net:fetch:*",)
    assert (s.authority.oov, s.authority.unmapped) == ((), ("mystery",))
    assert a.read(_obs(_msg())).authority.labels == ()


@pytest.mark.parametrize(
    ("cfg", "match"),
    [
        ({"labels": {}}, "field must be a dotted path"),
        ({"field": "a..b"}, "field must be a dotted path"),
        ({"field": "a", "labels": []}, "must be a table"),
        ({"field": "a", "labels": {"x": 1}}, "must map to a capability"),
        ({"field": "a", "labels": {"x": "bad"}}, "label 'x'"),
        ({"field": "a", "unknown": "maybe"}, "unknown must be"),
    ],
)
def test_map_adapter_config_errors(cfg: dict[str, Any], match: str) -> None:
    with pytest.raises(AdapterError, match=match):
        MapAdapter.from_config(cfg)


def test_label_limits() -> None:
    a = MapAdapter.from_config({"field": "s"})
    with pytest.raises(AdapterError, match="more than 256"):
        a.read(_obs({"s": ["x"] * 257}))
    with pytest.raises(AdapterError, match="list of strings"):
        a.read(_obs({"s": {"x": 1}}))


def test_get_adapter_and_toml_config(tmp_path: Path) -> None:
    p = tmp_path / "hopscope.toml"
    p.write_text('[audit.map]\nfield = "metadata.scopes"\n[audit.map.labels]\n"repo:read" = ["fs:read:/repo/*"]\n')
    assert get_adapter("map", load_config(p)).name == "map"
    assert get_adapter("dvaa").name == "dvaa"
    with pytest.raises(AdapterError, match=r"needs a config"):
        get_adapter("map", {})
    with pytest.raises(AdapterError, match="unknown adapter"):
        get_adapter("nope")
    (tmp_path / "bad.toml").write_text("[[[")
    with pytest.raises(AdapterError, match="bad.toml"):
        load_config(tmp_path / "bad.toml")
