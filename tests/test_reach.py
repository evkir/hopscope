"""hopscope reach: attribution of tool calls to callers, on hand-written events."""

from __future__ import annotations

import json

import pytest

import hopscope.cli as cli
from hopscope.reach.effect import effect_of
from hopscope.reach.engine import analyse
from hopscope.reach.events import SCHEMA, ReachError, read_events
from hopscope.reach.sniff import _tool
from hopscope.reach.stdio import server_id
from hopscope.scan.findings import Severity


def ev(kind, agent, **f):
    return {"schema": SCHEMA, "kind": kind, "agent": agent, **f}


def agent(name, port):
    return ev("agent", name, serves=[f"localhost:{port}"])


def send(a, port, t0, t1, **f):
    return ev("send", a, to=f"http://127.0.0.1:{port}/", t0=t0, t1=t1, **{"auth": None, **f})


def call(a, tool, t0, server="s", **f):
    return ev("call", a, server=server, tool=tool, t0=t0, t1=t0 + 0.1, **{"ok": True, "auth": None, **f})


def tools(a, *names, server="s"):
    return ev("tools", a, server=server, tools=[{"name": n} for n in names])


BASE = [agent("a", 1), agent("b", 2), agent("c", 3)]


def hits(events, rule="HSR001"):
    return {(f.path, f.tool): f for f in analyse(BASE + events).findings if f.rule == rule}


def test_tool_the_caller_lacks_is_reach_through_the_other_agent():
    got = hits([tools("a", "list_orders"), send("a", 2, 0, 10), call("b", "refund_order", 5)])
    f = got[(("a", "b"), "refund_order")]
    assert f.severity is Severity.HIGH and f.effect == "write" and "offered 1 tool" in f.detail


def test_tool_the_caller_has_itself_is_not_a_finding():
    assert not hits([tools("a", "refund_order"), send("a", 2, 0, 10), call("b", "refund_order", 5)])


def test_same_tool_name_on_another_server_is_another_tool():
    assert hits([tools("a", "refund_order", server="other"), send("a", 2, 0, 10), call("b", "refund_order", 5)])


def test_call_outside_the_request_is_not_attributed():
    assert not analyse([*BASE, send("a", 2, 0, 10), call("b", "refund_order", 11)]).findings


def test_two_hops_are_followed_to_every_caller():
    got = hits([send("a", 2, 0, 10), send("b", 3, 1, 9), call("c", "delete_x", 5)])
    assert set(got) == {(("a", "b", "c"), "delete_x"), (("b", "c"), "delete_x")}


def test_background_task_stays_open_until_it_is_seen_to_end():
    start = send("a", 2, 0, 1, task="t", state="working")
    end = ev("task", "a", to="http://localhost:2/", task="t", state="completed", t=20)
    assert hits([start, end, call("b", "send_mail", 15)])
    assert not hits([start, end, call("b", "send_mail", 25)])
    assert not hits([send("a", 2, 0, 1, task="t", state="completed"), call("b", "send_mail", 15)])


def test_caller_that_hung_up_is_still_the_reason():
    gone = send("a", 2, 0, 30, status=0)
    assert hits([gone, call("b", "send_mail", 45)])
    assert set(hits([gone, send("c", 2, 40, 50, status=200), call("b", "send_mail", 45)])) == {(("c", "b"), "send_mail")}


def test_overlapping_callers_are_marked_ambiguous():
    got = hits([send("a", 2, 0, 10), send("c", 2, 0, 10), call("b", "send_mail", 5)])
    assert len(got) == 2 and all(f.ambiguous for f in got.values())


def test_ambiguous_call_breaks_the_gate_only_if_new_under_every_request():
    cred = {"via": "authorization", "fp": "x"}
    both = [send("a", 2, 0, 10, auth=cred), send("c", 2, 0, 10, auth=cred), call("b", "send_mail", 5)]
    a_may = [tools("a", "send_mail"), *both]
    assert analyse(BASE + both).gate(Severity.MEDIUM)
    res = analyse(BASE + a_may)
    assert [f.caller for f in res.findings] == ["c"] and not res.gate(Severity.MEDIUM)
    assert analyse(BASE + [*a_may, send("c", 2, 20, 30, auth=cred), call("b", "send_mail", 25)]).gate(Severity.MEDIUM)
    known = frozenset({"HSR001|a>b|s|send_mail"})
    assert not analyse(BASE + both).gate(Severity.MEDIUM, known)


def test_cycles_terminate():
    assert hits([send("a", 2, 0, 10), send("b", 1, 1, 9), call("a", "send_mail", 5)])


def test_failed_calls_do_not_count_as_achieved():
    refused = [send("a", 2, 0, 10), call("b", "refund_order", 5, ok=False)]
    assert all(f.failed and f.severity is Severity.LOW for f in hits(refused).values())
    f = hits([*refused, call("b", "refund_order", 6)])[(("a", "b"), "refund_order")]
    assert not f.failed and f.severity is Severity.HIGH and f.count == 2


def test_unanswered_call_is_not_shown_as_done():
    lost = [send("a", 2, 0, 10), call("b", "refund_order", 5, ok=None)]
    key = (("a", "b"), "refund_order")
    assert hits(lost)[key].unanswered and hits(lost)[key].severity is Severity.HIGH
    for ok, unanswered, failed in ((True, False, False), (False, True, False)):
        for order in (1, -1):
            f = hits([lost[0], *[lost[1], call("b", "refund_order", 6, ok=ok)][::order]])[key]
            assert (f.unanswered, f.failed) == (unanswered, failed)


def test_credential_rules():
    cred, other = {"via": "authorization", "fp": "x"}, {"via": "authorization", "fp": "y"}
    none = [send("a", 2, 0, 10), call("b", "refund_order", 5, auth=other)]
    assert "itself carried one" in next(iter(hits(none, "HSR002").values())).detail
    own = [send("a", 2, 0, 10, auth=cred), call("b", "refund_order", 5, auth=other)]
    assert not hits(own, "HSR002") and not hits(own, "HSR003")
    assert hits([send("a", 2, 0, 10, auth=cred), call("b", "refund_order", 5, auth=cred)], "HSR003")


@pytest.mark.parametrize(("name", "hints", "effect"), [
    ("get_forecast", {}, "read"), ("deleteRecord", {}, "write"), ("getAndDelete", {}, "write"), ("frobnicate", {}, "unknown"),
    ("get_x", {"destructiveHint": True}, "write"), ("send_x", {"readOnlyHint": True}, "read"), ("reset", {}, "write"),
    ("address_lookup", {}, "read"), ("mark_all_read", {"readOnlyHint": False}, "write"), ("get_commit", {}, "read"),
    ("list_and_delete", {}, "write"), ("run_command", {}, "exec"), ("shell", {}, "exec"), ("run_report", {}, "write"),
    ("execute_sql", {"readOnlyHint": True}, "read"), ("search_code", {}, "read"), ("get_shell_history", {}, "read"),
])
def test_effect(name, hints, effect):
    assert effect_of(name, hints) == effect


@pytest.mark.parametrize(("name", "description", "effect"), [
    ("terminal_server", "Run a command in the terminal and return the output.", "exec"),
    ("sandbox", "Executes arbitrary Python code.", "exec"), ("ledger", "Deletes the entry.", "write"),
    ("oracle", "Gets the weather.", "unknown"), ("get_x", "Runs a shell command.", "exec"), ("oracle", None, "unknown"),
])
def test_description_raises_the_effect_and_is_not_stored(name, description, effect):
    recorded = _tool({"name": name, "description": description})
    assert effect_of(name, recorded) == effect
    assert "description" not in recorded and recorded.get("effect") in (None, "exec", "write")


def test_what_was_not_seen_is_said():
    blind = analyse([agent("a", 1), agent("b", 2), send("a", 2, 0, 1), send("a", 7, 0, 1),
                     ev("opaque", "a", host="x.com:443")]).blind
    assert len(blind) == 3


def test_server_id_keeps_secrets_out():
    assert server_id(["/usr/bin/npx", "-y", "@s/srv", "--token=abc", "k"]) == "stdio:npx @s/srv"
    assert server_id(["db", "postgres://u:p@h/db"]) == "stdio:db postgres://h"


def write(path, events):
    path.mkdir(exist_ok=True)
    (path / "e.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    return str(path)


def test_cli_baseline_fails_only_on_new_reach(tmp_path, capsys):
    one = [*BASE, send("a", 2, 0, 10), call("b", "refund_order", 5)]
    d, base, sarif = write(tmp_path / "d", one), str(tmp_path / "b.json"), tmp_path / "s.sarif"
    assert cli.main(["reach", d]) == 1
    assert cli.main(["reach", d, "--write-baseline", base]) == 0
    assert cli.main(["reach", d, "--baseline", base]) == 0
    write(tmp_path / "d", [*one, call("b", "delete_order", 6)])
    assert cli.main(["reach", d, "--baseline", base, "--sarif", str(sarif)]) == 1
    states = {r["baselineState"] for r in json.loads(sarif.read_text())["runs"][0]["results"]}
    assert states == {"new", "unchanged"}
    capsys.readouterr()


def test_cli_does_not_pass_on_nothing(tmp_path, capsys):
    assert cli.main(["reach", write(tmp_path / "d", BASE)]) == 4
    assert cli.main(["reach", str(tmp_path / "missing")]) == 4
    capsys.readouterr()


@pytest.mark.parametrize("line", ["x", "[]", '{"schema":"other"}', json.dumps(ev("call", "a")), json.dumps(ev("nope", "a")),
                                  json.dumps(ev("tools", "a", server="s", tools=[1])), json.dumps(ev("agent", "../a", serves=[]))])
def test_bad_events_are_errors_with_a_place(tmp_path, line):
    (tmp_path / "e.jsonl").write_text(line + "\n")
    with pytest.raises(ReachError, match=r"e\.jsonl:1"):
        read_events([tmp_path])
