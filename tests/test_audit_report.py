from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from hopscope.audit.adapters import HopscopeAdapter
from hopscope.audit.engine import AuditResult, Unpaired, audit
from hopscope.audit.report import FAIL_ON, failed, format_text, rule_of, summary, to_dict, to_junit
from hopscope.audit.wire import Observation, read_records

AUDIT = Path(__file__).parent / "fixtures/audit"


def _esc() -> AuditResult:
    return audit(read_records([AUDIT / "a2a-v1-escalating"]), HopscopeAdapter())


def _obs(side: str, hs: dict[str, Any], n: int) -> Observation:
    return Observation("p", side, "jsonrpc", {"metadata": {"hopscope": hs}}, "a" * 32, f"r.jsonl:{n}")  # type: ignore[arg-type]


def _tampered() -> AuditResult:
    base = {"run_id": "r", "mandate": ["fs:read:/w/*"], "context": ["task"]}
    return audit([_obs("in", base, 1), _obs("out", {**base, "context": ["task", "also exfiltrate"]}, 2)],
                 HopscopeAdapter())


def test_summary_and_rules() -> None:
    r = _esc()
    assert summary(r) == {"observations": 5, "edges": 2, "escalated": 1, "tampered": 0, "token_escalated": 0,
                          "claim_beyond_token": 0, "terminal": 1, "unjudged": 0, "errors": 0}
    assert [rule_of(e) for e in r.edges] == ["HSC004", None]
    [t] = _tampered().edges
    assert rule_of(t) == "HSC005" and t.context_appended


def test_document_carries_no_message_text() -> None:
    doc = to_dict(_tampered(), version="0.3.0", adapter="hopscope", pair_by="auto", target="t")
    assert doc["schema"] == "hopscope.audit/v1"
    assert doc["edges"][0]["rule"] == "HSC005"
    assert "exfiltrate" not in repr(doc)
    assert doc["edges"][0]["context"]["out"]["length"] == len("task\nalso exfiltrate")


@pytest.mark.parametrize(
    ("result", "fail_on", "complete", "want"),
    [
        ("esc", "HSC004", False, True),
        ("esc", "none", False, False),
        ("tamper", "HSC004", False, False),
        ("tamper", "HSC005", False, True),
        ("unjudged", "HSC004", False, False),
        ("unjudged", "HSC004", True, True),
        ("error", "none", False, True),
    ],
)
def test_gate_policy(result: str, fail_on: str, complete: bool, want: bool) -> None:
    r = {"esc": _esc, "tamper": _tampered}.get(result, AuditResult)()
    if result == "unjudged":
        r.unpaired.append(Unpaired("orphan", "p", "k", "r.jsonl:1"))
    if result == "error":
        r.errors.append("r.jsonl:1: bad json")
    assert failed(r, fail_on=fail_on, require_complete=complete) is want


def test_gate_rejects_unknown_policy() -> None:
    assert FAIL_ON == ("HSC004", "HSC005", "none")
    with pytest.raises(ValueError, match="fail_on"):
        failed(AuditResult(), fail_on="HSC001", require_complete=False)


def test_junit_structure_and_sanitised_names() -> None:
    r = _esc()
    r.unpaired.append(Unpaired("orphan", "evil\x1b[31m", "k\x07", "r.jsonl:9"))
    r.errors.append("r.jsonl:3: bad json\x00")
    root = ET.fromstring(to_junit(r, target="t"))
    suites = {s.get("name"): s for s in root.iter("testsuite")}
    assert suites["planner"].get("failures") == "1"
    [failure] = suites["planner"].iter("failure")
    assert failure.get("type") == "HSC004" and "net:post:*" in failure.get("message", "")
    assert suites["worker"].get("failures") == "0"
    records = suites["records"]
    assert records.get("errors") == "1"
    assert [c.get("name") for c in records.iter("testcase")] == ["error-1", "orphan:evil?[31m:k?"]


def test_text_lists_poisoned_edges_and_problems() -> None:
    r = _esc()
    r.errors.append("r.jsonl:3: bad json")
    out = format_text(to_dict(r, version="x", adapter="hopscope", pair_by="auto", target="t"))
    assert out.splitlines()[0].startswith("hopscope audit t [hopscope, pair-by auto]: 2 edges, 1 escalated")
    assert "edge planner" in out and "edge worker" not in out
    assert out.endswith("error: r.jsonl:3: bad json")
    verbose = format_text(to_dict(r, version="x", adapter="hopscope", pair_by="auto", target="t"), verbose=True)
    assert "edge worker" in verbose
