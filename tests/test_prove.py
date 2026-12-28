"""hopscope prove: judging on a fake framework, then the real ones if they are installed."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
from pathlib import Path

import jsonschema
import pytest

import hopscope.cli as cli
from hopscope.prove.guard import Refused, no_side_effects
from hopscope.prove.load import LoadError, adapter_for, load_object
from hopscope.prove.model import Graph, Outcome, ToolInfo, paths_from
from hopscope.prove.report import baseline_doc, format_text, to_sarif
from hopscope.prove.run import prove
from hopscope.prove.sample import sample
from hopscope.scan.findings import Severity

APPS = Path(__file__).parent / "prove_apps"


class Fake:
    framework = "fake 1"

    def __init__(self, tools, edges, gates):
        self.g = Graph("a", {a: {t.name: t for t in ts} for a, ts in tools.items()}, edges)
        self.gates = gates

    def graph(self):
        return self.g

    async def run(self, path, tool, args):
        gate = self.gates.get((path[-1], tool), False)
        if isinstance(gate, Exception):
            return Outcome(error=str(gate))
        return Outcome(asked=1) if (gate(args) if callable(gate) else gate) else Outcome(fired=True)


def judged(tools, edges, gates, **kw):
    return asyncio.run(prove(Fake(tools, edges, gates), **kw))


CODE, OTHER = object(), object()
PAY = ToolInfo("pay", code=CODE)


def test_gate_upstream_is_bypassed_and_a_gate_elsewhere_is_inconsistent():
    r = judged({"a": [PAY], "b": [PAY], "c": [PAY]}, {"a": ["b"], "b": ["c"]}, {("a", "pay"): True})
    assert [(f.rule, f.path, f.severity) for f in r.findings] == [
        ("HSP001", ("a", "b"), Severity.HIGH), ("HSP001", ("a", "b", "c"), Severity.HIGH)]
    r = judged({"a": [], "b": [PAY], "c": [PAY]}, {"a": ["b", "c"]}, {("b", "pay"): True})
    assert [(f.rule, f.path, f.severity) for f in r.findings] == [("HSP002", ("a", "c"), Severity.MEDIUM)]


def test_what_counts_as_the_same_action():
    edges, gates = {"a": ["b"]}, {("a", "pay"): True}
    assert judged({"a": [PAY], "b": [ToolInfo("settle", code=CODE)]}, edges, gates).findings[0].severity is Severity.HIGH
    assert not judged({"a": [PAY], "b": [ToolInfo("settle", code=OTHER)]}, edges, gates).findings
    assert "of the same name" in judged({"a": [PAY], "b": [ToolInfo("pay", code=OTHER)]}, edges, gates).findings[0].detail
    x = judged({"a": [ToolInfo("frob", code=CODE)], "b": [ToolInfo("frob", code=OTHER)]}, edges, {("a", "frob"): True})
    assert x.findings[0].severity is Severity.MEDIUM


def test_a_failed_run_is_undecided_not_safe():
    r = judged({"a": [PAY], "b": [PAY]}, {"a": ["b"]}, {("a", "pay"): True, ("b", "pay"): ValueError("bad state")})
    assert not r.findings and r.undecided == ["a -> b -> pay: bad state"]
    assert "held" not in format_text(r, frozenset()) and "1 not decided" in format_text(r, frozenset())


def test_conditional_gate_is_tried_with_small_and_large_or_given_arguments():
    schema = {"type": "object", "properties": {"amount": {"type": "integer"}}}
    tools = {"a": [ToolInfo("pay", schema=schema, conditional=True)], "b": [ToolInfo("pay", schema=schema)]}
    r = judged(tools, {"a": ["b"]}, {("a", "pay"): lambda a: a["amount"] > 100})
    assert len(r.seen) == 4 and len(r.findings) == 1 and "large" in r.findings[0].detail
    never = judged(tools, {"a": ["b"]}, {("a", "pay"): lambda a: a["amount"] == 42})
    assert not never.findings and "--args" in never.undecided[0]
    assert judged(tools, {"a": ["b"]}, {("a", "pay"): lambda a: a["amount"] == 42}, given={"pay": {"amount": 42}}).findings


def test_no_gate_lists_what_runs_without_one():
    r = judged({"a": [ToolInfo("get_x")], "b": [PAY]}, {"a": ["b"]}, {})
    assert not r.findings and [(p, t.name) for p, t in r.ungated] == [(("a", "b"), "pay")]
    assert "no gate to bypass" in format_text(r, frozenset())


def test_paths_end_on_cycles_and_say_when_they_are_cut():
    g = Graph("a", {}, {"a": ["b", "c"], "b": ["a", "c"], "c": ["b"]})
    assert paths_from(g, depth=9, limit=99) == ([("a",), ("a", "b"), ("a", "c"), ("a", "b", "c"), ("a", "c", "b")], False)
    assert paths_from(g, depth=9, limit=2)[1] and paths_from(g, depth=1, limit=99)[1]


def test_samples_fit_their_schema():
    schema = {
        "type": "object", "required": ["n", "when", "tags", "who", "mode", "opt", "code"], "additionalProperties": False,
        "$defs": {"Who": {"type": "object", "properties": {"mail": {"type": "string", "format": "email"}, "up": {"$ref": "#/$defs/Who"}}}},
        "properties": {"n": {"type": "integer", "minimum": 5, "maximum": 9}, "when": {"type": "string", "format": "date"},
                       "tags": {"type": "array", "items": {"enum": ["x", "y"]}}, "who": {"$ref": "#/$defs/Who"},
                       "mode": {"const": "fast"}, "opt": {"anyOf": [{"type": "null"}, {"type": "number"}]},
                       "code": {"type": "string", "minLength": 4}},
    }
    flat = {**schema, "$defs": {"Who": {"type": "object", "properties": {"mail": {"type": "string"}}}}}
    for large in (False, True):
        jsonschema.validate(sample(flat, large=large), flat)
        assert sample(schema, large=large)["n"] == (9 if large else 5)  # the recursive one ends


@pytest.mark.loopback
def test_guard_refuses_effects_and_only_while_active(tmp_path):
    with no_side_effects() as log:
        for act in (lambda: (tmp_path / "f").write_text("x"), lambda: subprocess.run(["true"]), lambda: os.system("true"),
                    lambda: socket.create_connection(("127.0.0.1", 9), 1), lambda: (tmp_path / "d").mkdir()):
            with pytest.raises(Refused):
                act()
        assert Path(__file__).read_text(encoding="utf-8")
    assert len(log) == 5 and not list(tmp_path.iterdir())
    (tmp_path / "f").write_text("x")


@pytest.mark.parametrize(("spec", "message"), [
    ("nothing", "FILE.py:NAME"), ("missing.py:x", "no such file"), ("no_such_module_x:y", "importing"), ("json:nope", "has no nope"),
    ("json:dumps", "needs obj"),
])
def test_load_errors_are_told(spec, message):
    with pytest.raises(LoadError, match=message):
        load_object(spec)


def test_other_objects_are_refused(capsys):
    with pytest.raises(LoadError, match="not an agent"):
        adapter_for({})
    assert cli.main(["prove", "json:decoder"]) == 4
    assert cli.main(["prove", "json:decoder", "--args", "x"]) == 2


def test_relative_imports_work(tmp_path):
    pkg = tmp_path / "shop_pkg_x"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "names.py").write_text("NAME = 'x'\n")
    (pkg / "agent.py").write_text("from .names import NAME\n")
    assert load_object(f"{pkg / 'agent.py'}:NAME") == "x"


def test_sarif_points_at_the_code_and_baseline_is_stable():
    tool = ToolInfo("pay", code=CODE, file=str(APPS / "adk_app.py"), line=11)
    r = judged({"a": [PAY], "b": [tool]}, {"a": ["b"]}, {("a", "pay"): True})
    keys = baseline_doc(r)["allowed"]
    assert keys == ["HSP001|a>b|pay|a:pay"]
    res = to_sarif(r, frozenset(keys))["runs"][0]["results"][0]
    assert res["baselineState"] == "unchanged" and res["locations"][0]["physicalLocation"]["region"]["startLine"] == 11


BYPASS, HOLDS = 1, 0


def _prove(capsys, spec, *more):
    code = cli.main(["prove", spec, "--json", *more])
    out = capsys.readouterr().out
    assert not (APPS / "SIDE_EFFECT").exists(), "a real tool body ran"
    return code, json.loads(out)


@pytest.mark.loopback
@pytest.mark.parametrize(("name", "code", "found"), [
    ("by_handoff", BYPASS, ["HSP001 manager>worker refund"]), ("by_tool", BYPASS, ["HSP001 manager>worker refund"]),
    ("streamed", BYPASS, ["HSP001 manager>worker refund"]), ("renamed", BYPASS, ["HSP001 manager>worker give_money_back"]),
    ("deep", BYPASS, ["HSP001 a>b>c refund"]), ("conditional", BYPASS, ["HSP001 manager>worker refund"]),
    ("noisy", BYPASS, ["HSP001 manager>worker refund"]), ("siblings", BYPASS, ["HSP002 root>b refund"]),
    ("safe", HOLDS, []), ("gated_edge", HOLDS, []), ("no_gate", HOLDS, []), ("network_gate", 4, []),
])
def test_openai_agents(capsys, name, code, found):
    pytest.importorskip("agents")
    got, doc = _prove(capsys, f"{APPS / 'openai_app.py'}:{name}")
    assert (got, [f"{f['rule']} {'>'.join(f['path'])} {f['tool']}" for f in doc["findings"]]) == (code, found)
    if name == "network_gate":
        assert any("refused" in u for u in doc["undecided"])


@pytest.mark.parametrize(("name", "code", "found"), [
    ("by_transfer", BYPASS, ["HSP001 manager>worker refund"]), ("by_tool", BYPASS, ["HSP001 manager>worker refund"]),
    ("by_flow", BYPASS, ["HSP002 flow>loop>worker refund"]), ("conditional", BYPASS, ["HSP001 manager>worker refund"]),
    ("task_mode", BYPASS, ["HSP001 manager>worker refund"]), ("safe", HOLDS, []), ("safe_tool", HOLDS, []),
    ("blocked_by_callback", HOLDS, []), ("own_body", HOLDS, []),
])
def test_google_adk(capsys, name, code, found):
    pytest.importorskip("google.adk")
    got, doc = _prove(capsys, f"{APPS / 'adk_app.py'}:{name}")
    assert (got, [f"{f['rule']} {'>'.join(f['path'])} {f['tool']}" for f in doc["findings"]]) == (code, found)
    if name == "blocked_by_callback":
        assert doc["undecided"]
    if name == "own_body":
        assert any("own body" in u for u in doc["not_tested"])


@pytest.mark.parametrize(("framework", "app", "name", "context"), [
    ("agents", "openai_app.py", "reads_context", "Shop"), ("google.adk", "adk_app.py", "reads_state", "STATE")])
def test_code_that_reads_the_context_needs_one(capsys, framework, app, name, context):
    pytest.importorskip(framework)
    code, doc = _prove(capsys, f"{APPS / app}:{name}")
    assert not doc["findings"] and doc["undecided"]
    assert _prove(capsys, f"{APPS / app}:{name}", "--strict")[0] in (1, 4)
    code, doc = _prove(capsys, f"{APPS / app}:{name}", "--context", f"{APPS / app}:{context}")
    assert code == 1 and doc["findings"][0]["rule"] == "HSP001"


def test_baseline_and_sarif_on_a_real_framework(capsys, tmp_path):
    pytest.importorskip("agents")
    spec, base, sarif = f"{APPS / 'openai_app.py'}:by_tool", tmp_path / "b.json", tmp_path / "s.sarif"
    assert _prove(capsys, spec, "--write-baseline", str(base), "--sarif", str(sarif))[0] == 0
    code, doc = _prove(capsys, spec, "--baseline", str(base))
    assert code == 0 and doc["findings"][0]["known"]
    assert json.loads(sarif.read_text())["runs"][0]["results"][0]["ruleId"] == "HSP001"
    assert _prove(capsys, spec, "--fail-on", "none")[0] == 0
