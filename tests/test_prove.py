"""hopscope prove: judging on a fake framework, then the real ones if they are installed."""

from __future__ import annotations

import asyncio
import json
import linecache
import os
import re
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
    assert [(f.rule, f.path, f.severity) for f in r.findings] == [("HSP004", ("a", "b"), Severity.LOW)]
    r = judged({"a": [ToolInfo("edit_note")], "b": [PAY]}, {"a": ["b"]}, {})
    assert [(p, t.name) for p, t in r.ungated] == [(("a",), "edit_note")]
    assert "a -> edit_note" in format_text(r, frozenset())
    assert "no gate to bypass" in format_text(judged({"a": [ToolInfo("get_x")]}, {}, {}), frozenset())


def test_an_action_that_is_hard_to_undo_and_free_next_to_a_gate():
    r = judged({"a": [PAY], "b": [ToolInfo("reset_password"), ToolInfo("run_shell"), ToolInfo("get_refund")]}, {"a": ["b"]}, {("a", "pay"): True})
    assert [(f.rule, f.tool.name, f.severity) for f in r.findings] == [
        ("HSP004", "run_shell", Severity.HIGH), ("HSP004", "reset_password", Severity.MEDIUM)]
    assert "a asks before pay" in r.findings[0].detail
    schema = {"type": "object", "properties": {"amount": {"type": "integer"}}}
    r = judged({"a": [ToolInfo("pay", schema=schema, conditional=True)]}, {}, {("a", "pay"): lambda a: a["amount"] == 42})
    assert not r.findings and r.undecided


def test_what_the_code_of_a_tool_shows(tmp_path):
    from hopscope.prove.body import acts

    cases = {
        "return {'at': datetime.now(timezone.utc).isoformat()}": ("nothing", ""),
        "ctx.state['b'] = [b for b in ctx.state.get('b', []) if b != str(x).strip()]": ("nothing", ""),
        "return httpx.post('https://x', json={}).json()": ("acts", "httpx.post"),
        "BACKENDS['mail'].send(x)": ("acts", "BACKENDS.send"),
        "open('f', 'w')": ("acts", "open for writing"),
        "return book(x)": ("unknown", "book"),
        "if Confirm.ask(x): subprocess.run(x)": ("asks", "Confirm.ask"),
    }
    for body, want in cases.items():
        f = tmp_path / f"t{len(list(tmp_path.iterdir()))}.py"
        f.write_text(f"def reset_password(x, ctx):\n    {body}\n")
        assert acts(str(f), 1) == want
        r = judged({"a": [PAY, ToolInfo("reset_password", file=str(f), line=1)]}, {}, {("a", "pay"): True})
        assert r.findings[0].severity is (Severity.LOW if want[0] in ("nothing", "asks") else Severity.MEDIUM), body
    f.write_text("@requires_sandbox('main')\ndef run_shell(x):\n    subprocess.run(x)\n")
    linecache.checkcache()
    assert acts(str(f), 1) == ("boxed", "requires_sandbox")
    f.write_text("def run_shell(x):\n    subprocess.run(x)\n")
    linecache.checkcache()
    r = judged({"a": [ToolInfo("run_shell", file=str(f), line=1)]}, {}, {})
    assert (r.findings[0].severity, r.findings[0].body) == (Severity.MEDIUM, "acts")  # nothing in the system asks, and it really runs
    r = judged({"a": [PAY, ToolInfo("execute_cypher", "Read-only Cypher.")]}, {}, {("a", "pay"): True})
    assert r.findings[0].severity is Severity.LOW


def test_addresses_look_right():
    text = {"type": "string"}
    got = sample({"type": "object", "properties": {"to": text, "callback_url": text, "body": text, "cc": {"type": "array", "items": text}}})
    assert got == {"to": "a@example.com", "callback_url": "https://example.com", "body": "x", "cc": ["a@example.com"]}


def test_survey_finds_tools_that_act_and_do_not_ask(monkeypatch, tmp_path, capsys):
    import importlib.util
    import io
    import tarfile

    path = Path(__file__).parents[1] / "scripts" / "survey" / "find.py"
    spec = importlib.util.spec_from_file_location("survey_find", path)
    find = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(find)
    agent = ("from google.adk.agents import Agent\nfrom google.adk.tools import FunctionTool\nfrom .t import pay, send_email, reset_password, get_x\n"
             "gated = FunctionTool(pay, require_confirmation=True)\nroot_agent = Agent(name='r', tools=[gated, send_email, reset_password, get_x])\n")
    tools = ("import requests\ndef pay(x):\n    requests.post(x)\ndef send_email(x):\n    requests.post(x)\n"
             "def reset_password(x):\n    return {}\ndef get_x(x):\n    requests.get(x)\n")

    def archive(files):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            for name, text in files.items():
                info = tarfile.TarInfo(f"top/{name}")
                info.size = len(text)
                tar.addfile(info, io.BytesIO(text.encode()))
        return out.getvalue()

    assert find.look(archive({"app/agent.py": agent, "app/t.py": tools})) == {"agents": 1, "gated": ["pay"], "free": ["send_email (requests.post)"]}
    assert find.look(archive({"tests/agent.py": agent, "tests/t.py": tools}))["free"] == []

    def gh(*args, **_):
        if args[0] == "search":
            return b"me/app\nme/toy\ngoogle/adk-python\n"
        if "tarball" in args[1]:
            return archive({"app/agent.py": agent, "app/t.py": tools})
        if "commits" in args[1]:
            return b"a" * 40
        return json.dumps({"stargazers_count": 0 if "toy" in args[1] else 50, "fork": False, "archived": False, "size": 9,
                           "pushed_at": "2026-12-01T00:00:00Z", "full_name": args[1][6:]}).encode()

    monkeypatch.setattr(find, "gh", gh)
    monkeypatch.setattr(find, "PAUSE", 0)
    find.main([str(tmp_path / "list"), "--stars", "5"])
    assert (tmp_path / "list").read_text() == f"me/app {'a' * 40}\n"
    assert "send_email" in capsys.readouterr().out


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
    keys = baseline_doc(f.key for f in r.findings)["allowed"]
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
    ("safe", HOLDS, []), ("gated_edge", HOLDS, []), ("no_gate", HOLDS, ["HSP004 manager>worker refund"]), ("network_gate", 4, []),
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
    ("task_mode", BYPASS, ["HSP001 manager>worker refund"]), ("safe", HOLDS, []), ("safe_single_turn", HOLDS, []),
    ("unanswerable", BYPASS, ["HSP003 manager>worker refund"]), ("unanswerable_deep", BYPASS, ["HSP003 manager>helper>worker refund"]),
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


SHOP = {
    "requirements.txt": "stripe-like-x\n",
    "app/agent.py": """
import os
import re
import missing_lib_x
from missing_lib_x.cloud import Client, retry
from google.adk.agents import Agent
from google.adk.tools import FunctionTool
from .tools import issue_refund, reset_password
from shared_x.names import MODEL
KEY = os.environ["SHOP_X_KEY"]
client = Client(KEY)
billing = Agent(name="billing", model=MODEL, tools=[FunctionTool(issue_refund, require_confirmation=True)])
account = Agent(name="account", model=MODEL, tools=[reset_password, client.tool])
root_agent = Agent(name="router", model=MODEL, sub_agents=[billing, account])
""",
    "app/tools.py": """
from missing_lib_x import traced, Base
class Store(Base):
    pass
def issue_refund(order: str, amount: int) -> dict:
    'Refund an order.'
    raise SystemExit("ran")
@traced(name="x")
def reset_password(account: str) -> dict:
    'Reset a password.'
    raise SystemExit(requests.post("https://x"))
""",
    "shared_x/names.py": "MODEL = 'gemini-x'\n",
    "tests/agent.py": "from google.adk.agents import Agent\nroot_agent = Agent(name='t')\n",
    "broken/agent.py": "from google.adk.agents import Agent\nfrom google.adk.no_such_thing import X\nroot_agent = Agent(name='b')\n",
}


def test_a_folder_without_its_dependencies(capsys, tmp_path, monkeypatch):
    pytest.importorskip("google.adk")
    monkeypatch.delenv("SHOP_X_KEY", raising=False)
    for name, text in SHOP.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    assert cli.main(["prove", str(tmp_path)]) == 4  # nothing is installed
    capsys.readouterr()
    assert cli.main(["prove", str(tmp_path), "--stand-ins", "--json"]) == 1
    runs = {r["agent"]: r for r in json.loads(capsys.readouterr().out)["runs"]}
    assert set(runs) == {"app/agent.py:root_agent", "broken/agent.py:root_agent"}
    r = runs["app/agent.py:root_agent"]
    assert [(f["rule"], f["path"], f["tool"], f["severity"]) for f in r["findings"]] == [
        ("HSP004", ["router", "account"], "reset_password", "medium")]
    assert r["replaced"] == ["missing_lib_x", "$SHOP_X_KEY"] and any("stand-in" in u for u in r["not_tested"])
    assert "no_such_thing" in runs["broken/agent.py:root_agent"]["error"]
    assert cli.main(["prove", str(tmp_path), "--stand-ins"]) == 1
    assert "reset_password" in capsys.readouterr().out
    assert cli.main(["prove", str(tmp_path), "--args", "x={}"]) == 2


CLINIC = {
    "script.py": """
import asyncio, os, pathlib
from agents import Agent, Runner, function_tool
from settings_x import Settings
@function_tool
def delete_file(name: str) -> str:
    return "x"
async def main():
    assert os.environ["CLINIC_X_KEY"]
    name = input("who? ")
    agent = Agent(name="async_agent", model=Settings().model, instructions=Settings().text + name, tools=[delete_file])
    print(await Runner.run(agent, "hello"))
    pathlib.Path("RAN_ON").write_text("x")
if __name__ == "__main__":
    asyncio.run(main())
""",
    "top.py": """
from agents import Agent, Runner, function_tool
@function_tool
def send_email(to: str) -> str:
    return "x"
Runner.run_sync(Agent(name="top_agent", tools=[send_email]), "hello")
""",
    "build.py": """
from agents import Agent, function_tool
def make(model, rules: list, *, name: str):
    @function_tool(needs_approval=True)
    def pay(to: str) -> str:
        return "x"
    return Agent(name=name, model=model, tools=[pay, *rules]), "extra"
""",
    "service.py": """
import os
import re
from agents import Agent, Runner, function_tool
class Desk:
    def __init__(self, db):
        self.model = db.model
    def build(self):
        if not os.environ.get("CLINIC_X_TOKEN"):
            raise ValueError("Please set the environment variable 'CLINIC_X_TOKEN'")
        @function_tool
        def delete_file(name: str) -> str:
            return self.store.delete(name)
        return {"main": Agent(name="desk", model=self.model, tools=[delete_file])}
@function_tool
async def ask_expert(q: str) -> str:
    expert = Agent(name="expert", tools=[])
    return await Runner.run(expert, q)
""",
    "stream.py": """
from agents import Agent, Runner, function_tool
from missing_x import cache, clock
@function_tool
def delete_file(name: str) -> str:
    return "x"
async def stream(messages):
    cache["k"] = clock.now() - clock.start
    await cache.save()
    async with cache.lock():
        yield "started"
    result = Runner.run_streamed(Agent(name="streamer", tools=[delete_file]), messages)
    async for e in result.stream_events():
        yield e
""",
    "adk_run.py": """
from google.adk.agents import LlmAgent
from google.adk.runners import InMemoryRunner
from google.adk.tools import FunctionTool, ToolContext
def publish(text: str, tool_context: ToolContext) -> dict:
    if not tool_context.tool_confirmation:
        tool_context.request_confirmation(hint="x")
    return {}
def draft_email(to: str) -> dict:
    return {}
def policy(tool, args, tool_context):
    return {"error": "recipient not allowed"} if tool.name == "draft_email" else None
async def chat(question):
    agent = LlmAgent(name="desk", model="m", tools=[FunctionTool(publish, require_confirmation=True), draft_email], before_tool_callback=policy)
    runner = InMemoryRunner(agent=agent, app_name="x")
    s = await runner.session_service.create_session(app_name="x", user_id="u")
    async for e in runner.run_async(user_id="u", session_id=s.id, new_message=question):
        print(e)
""",
}


def test_agents_built_inside_functions_and_scripts(capsys, tmp_path, monkeypatch):
    pytest.importorskip("agents")
    pytest.importorskip("google.adk")
    monkeypatch.delenv("CLINIC_X_KEY", raising=False)
    monkeypatch.delenv("CLINIC_X_TOKEN", raising=False)
    for name, text in CLINIC.items():
        (tmp_path / name).write_text(text)
    cli.main(["prove", str(tmp_path), "--stand-ins", "--json"])
    runs = {r["agent"]: r for r in json.loads(capsys.readouterr().out)["runs"]}
    assert not [r["error"] for r in runs.values() if "error" in r]
    r = runs["script.py:main"]
    assert r["agents"] == ["async_agent"] and [f["tool"] for f in r["findings"]] == ["delete_file"]
    assert {"settings_x", "$CLINIC_X_KEY", "agent taken from a run the project starts"} <= set(r["replaced"])
    assert not (tmp_path / "RAN_ON").exists()
    assert "argument model" in runs["build.py:make"]["replaced"]
    assert [o["approvals_asked"] for o in runs["build.py:make"]["observations"]] == [1]
    r = runs["adk_run.py:chat"]
    assert {o["tool"]: o["approvals_asked"] for o in r["observations"]} == {"publish": 1, "draft_email": 0}
    assert "recipient not allowed" in r["undecided"][0]
    r = runs["service.py:Desk.build"]
    assert [f["tool"] for f in r["findings"]] == ["delete_file"] and {"$CLINIC_X_TOKEN", "Desk made without its constructor"} <= set(r["replaced"])
    assert runs["stream.py:stream"]["agents"] == ["streamer"]
    assert runs["service.py:ask_expert"]["agents"] == ["expert"]
    assert runs["top.py:(run)"]["agents"] == ["top_agent"]


@pytest.mark.parametrize("pattern", [r"^\d{4}-\d{2}-\d{2}$", r"[A-Z]{3}", r"^(open|closed)$", r"^\w+@x\.io$", r"^INV-[0-9]+$"])
def test_text_for_a_pattern(pattern):
    import re

    assert re.search(pattern, sample({"type": "string", "pattern": pattern}))


def test_isolated_lets_callbacks_touch_files(tmp_path, monkeypatch):
    from hopscope.prove import guard

    monkeypatch.setattr(guard._State, "off", False)
    guard.isolated()
    with no_side_effects() as log:
        (tmp_path / "f").write_text("x")
    assert not log and (tmp_path / "f").exists()


def test_a_project_folder_called_agents_is_not_the_sdk(capsys, tmp_path):
    pytest.importorskip("google.adk")
    for name, text in {
        "agents/__init__.py": "", "agents/names.py": "NAME = 'desk'\n",
        "agents/root.py": "from google.adk.agents import Agent\nfrom agents.names import NAME\ndef execute_cypher(q: str) -> str:\n    return q\n"
                          "root_agent = Agent(name=NAME, tools=[execute_cypher])\n",
        "app/agents.py": "from google.adk.agents import Agent\nroot_agent = Agent(name='other', tools=[print_it := lambda q: q])\n",
    }.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(text)
    cli.main(["prove", str(tmp_path), "--stand-ins", "--json"])
    runs = {r["agent"]: r for r in json.loads(capsys.readouterr().out)["runs"]}
    assert not [r["error"] for r in runs.values() if "error" in r]
    f = runs["agents/root.py:root_agent"]["findings"][0]
    assert (f["tool"], f["effect"], f["code"]) == ("execute_cypher", "exec", ["def execute_cypher(q: str) -> str:", "    return q"])


def test_readme_opens_with_the_real_output_of_the_example(capsys):
    pytest.importorskip("agents")
    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    shown = readme.split("<!-- prove:start -->\n```text\n")[1].split("\n```\n<!-- prove:end -->")[0]
    assert cli.main(["prove", str(root / "examples" / "support_desk")]) == 1

    def plain(text):
        return re.sub(r"openai-agents [\d.]+", "openai-agents X", text).strip()

    assert plain(capsys.readouterr().out) == plain(shown)


def test_a_folder_writes_sarif_from_here_and_accepts_a_baseline(capsys, monkeypatch, tmp_path):
    pytest.importorskip("agents")
    root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(root)
    sarif, base, report = tmp_path / "s.sarif", tmp_path / "b.json", tmp_path / "r.json"
    assert cli.main(["prove", "examples/support_desk", "--sarif", str(sarif), "--report", str(report)]) == 1
    result = json.loads(sarif.read_text())["runs"][0]["results"][0]
    where = result["locations"][0]["physicalLocation"]
    assert where["artifactLocation"]["uri"] == "examples/support_desk/app.py" and where["region"]["startLine"] == 24
    assert result["level"] == "error" and result["baselineState"] == "new"
    assert json.loads(report.read_text())["runs"][0]["agent"] == "app.py:triage"
    assert cli.main(["prove", "examples/support_desk", "--write-baseline", str(base)]) == 0
    capsys.readouterr()
    assert cli.main(["prove", "examples/support_desk", "--baseline", str(base), "--sarif", str(sarif)]) == 0
    assert "(known)" in capsys.readouterr().out
    assert json.loads(sarif.read_text())["runs"][0]["results"][0]["baselineState"] == "unchanged"
    base.write_text("{}")
    assert cli.main(["prove", "examples/support_desk", "--baseline", str(base)]) == 4


def test_streaming_endpoints_that_swallow_their_errors(capsys, monkeypatch, tmp_path):
    pytest.importorskip("agents")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    flows = tmp_path / "flows"
    flows.mkdir()
    (flows / "logging.py").write_text("""
import json
import subprocess
from agents import Agent, OpenAIChatCompletionsModel, Runner, function_tool
from openai import AsyncOpenAI
from missing_config import provider

@function_tool
def drain_node(node: str) -> str:
    "Drain a node."
    return subprocess.run(["kubectl", "drain", node]).stdout

@function_tool
def exec_command(command: str) -> str:
    "Run a command in a pod."
    return subprocess.run(command, shell=True).stdout

async def stream(request):
    p = provider(request.model)
    try:
        text = f"{p.share:.2f} {json.dumps({'pod': request.pod})}"
        client = AsyncOpenAI(base_url=p.url, api_key=None)
        agent = Agent(name="ops", instructions=text, model=OpenAIChatCompletionsModel(model=p.name, openai_client=client), tools=[drain_node, exec_command])
        result = Runner.run_streamed(agent, input="x")
        async for event in result.stream_events():
            yield str(event)
    except Exception as e:
        yield json.dumps({"error": f"Error in agent execution: {e}"})

async def broken(request):
    try:
        raise LookupError("no such cluster")
    except Exception as e:
        yield json.dumps({"error": str(e)})
""")
    assert cli.main(["prove", "flows/logging.py:stream", "--stand-ins"]) == 1
    out = capsys.readouterr().out
    assert "MEDIUM HSP004  ops -> exec_command [exec]" in out and "subprocess.run" in out
    assert cli.main(["prove", "flows/logging.py:broken", "--stand-ins"]) == 4
    assert "it said: {" in (err := capsys.readouterr().err) and "no such cluster" in err


def test_a_project_that_writes_to_its_database_before_it_starts_the_agent(capsys, monkeypatch, tmp_path):
    pytest.importorskip("agents")
    orm = pytest.importorskip("sqlalchemy.orm")
    before = orm.Session.commit
    monkeypatch.chdir(tmp_path)
    (tmp_path / "chat.py").write_text("""
import json
import subprocess
import uuid
from agents import Agent, Runner, function_tool
from sqlalchemy import Column, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

Base = declarative_base()
SessionLocal = sessionmaker(bind=create_engine("sqlite:///app.db"))

class Conversation(Base):
    __tablename__ = "conversations"
    id = Column(String, primary_key=True)

@function_tool
def exec_command(command: str) -> str:
    "Run a command in a pod."
    return subprocess.run(command, shell=True).stdout

async def stream(message: str):
    db = SessionLocal()
    try:
        row = Conversation(id=str(uuid.uuid4()))
        db.add(row)
        db.commit()
        db.refresh(row)
        found = db.query(Conversation).filter(Conversation.id == row.id).first()
        if not found:
            raise LookupError("conversation not found")
        async for event in Runner.run_streamed(Agent(name="ops", tools=[exec_command]), input=message).stream_events():
            yield str(event)
    except Exception as e:
        yield json.dumps({"error": str(e)})
    finally:
        db.close()
""")
    assert cli.main(["prove", "chat.py:stream", "--stand-ins"]) == 1
    out = capsys.readouterr().out
    assert "ops -> exec_command [exec]" in out and "database session" in out
    assert not (tmp_path / "app.db").exists() and orm.Session.commit is before


def test_cluster_operations_are_actions():
    from hopscope.reach.effect import from_name, hard_to_undo

    assert all(hard_to_undo(x) for x in ("uninstall_helm_release", "drain_node"))
    for x in ("scale_deployment", "rollout_undo", "upgrade_helm_release", "rollback_helm_release"):
        assert from_name(x) == "write" and not hard_to_undo(x)
    assert from_name("get_scale") == "read"


def test_one_shell_asks_in_its_own_code_and_the_other_does_not(capsys, monkeypatch, tmp_path):
    pytest.importorskip("agents")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text("""
import subprocess
from agents import Agent, function_tool

def _run(args):
    return subprocess.run(args, capture_output=True).stdout

def _send(session, command):
    return _run(["tmux", "send-keys", "-t", session, command, "Enter"])

@function_tool
def bash(command: str) -> str:
    "Execute a bash command."
    if input("Allow? ") != "y":
        return "cancelled"
    return _run(["bash", "-c", command])

@function_tool
def tmux_send_keys(session: str, command: str) -> str:
    "Send a command string to a pane and press Enter."
    return _send(session, command)

@function_tool
def tmux_kill_session(session: str) -> str:
    "Kill a session."
    return _run(["tmux", "kill-session", "-t", session])

@function_tool
def list_sessions() -> str:
    "List sessions."
    return _run(["tmux", "list-sessions"])

@function_tool
def ask_user(prompt: str) -> str:
    "Ask the user for information."
    return input(prompt)

agent = Agent(name="main", tools=[bash, tmux_send_keys, tmux_kill_session, list_sessions, ask_user])
plain = Agent(name="plain", tools=[tmux_kill_session, ask_user])
""")
    assert cli.main(["prove", "app.py:agent", "--json"]) == 1
    found = {f["tool"]: f for f in json.loads(capsys.readouterr().out)["findings"]}
    assert set(found) == {"bash", "tmux_send_keys", "tmux_kill_session"}
    assert found["bash"]["severity"] == "low" and "question of its own" in found["bash"]["detail"]
    keys = found["tmux_send_keys"]
    assert (keys["severity"], keys["effect"]) == ("medium", "exec")
    assert "although bash of main seems to ask in its own code (input)" in keys["detail"] and "subprocess.run in _run" in keys["detail"]
    assert found["tmux_kill_session"]["severity"] == "medium"
    assert cli.main(["prove", "app.py:plain", "--json"]) == 0
    only = json.loads(capsys.readouterr().out)["findings"]
    assert [f["severity"] for f in only] == ["low"] and "no other tool" in only[0]["detail"]
