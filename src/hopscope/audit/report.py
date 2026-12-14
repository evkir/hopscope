"""Audit outputs: ``hopscope.audit/v1`` JSON, JUnit XML, terminal text, and the gate policy.

Hop names, keys and labels come from recorded traffic: every text sink sanitises them, and no
output carries message text (context is length + short sha256 only).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import defaultdict
from typing import Any

from hopscope.audit.engine import AuditResult
from hopscope.probe.chain import EdgeReading
from hopscope.probe.report import edge_to_dict, format_edge

SCHEMA = "hopscope.audit/v1"
FAIL_ON = ("HSC004", "HSC005", "none")


def _safe(s: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in s)


def rule_of(e: EdgeReading) -> str | None:
    """HSC004 when the hop escalated, HSC005 when it only tampered (exclusive, as in SARIF)."""
    if e.escalated:
        return "HSC004"
    return "HSC005" if e.poisoned else None


def summary(r: AuditResult) -> dict[str, int]:
    rules = [rule_of(e) for e in r.edges]
    return {
        "observations": r.observations,
        "edges": len(r.edges),
        "escalated": rules.count("HSC004"),
        "tampered": rules.count("HSC005"),
        "terminal": len(r.terminal),
        "unjudged": len(r.unjudged),
        "errors": len(r.errors),
    }


def to_dict(r: AuditResult, *, version: str, adapter: str, pair_by: str, target: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "version": version,
        "target": target,
        "adapter": adapter,
        "pair_by": pair_by,
        "summary": summary(r),
        "edges": [{**edge_to_dict(e, target=target), "rule": rule_of(e), "candidates": n}
                  for e, n in zip(r.edges, r.candidates or [1] * len(r.edges), strict=True)],
        "unjudged": [{"kind": u.kind, "hop": u.hop, "key": u.key, "source": u.source} for u in r.unjudged],
        "errors": list(r.errors),
    }


def failed(r: AuditResult, *, fail_on: str, require_complete: bool) -> bool:
    """Gate verdict. Errors always fail; unjudged egress fails only with ``require_complete``."""
    if fail_on not in FAIL_ON:
        raise ValueError(f"fail_on must be one of {', '.join(FAIL_ON)}")
    if r.errors or (require_complete and r.unjudged):
        return True
    if fail_on == "none":
        return False
    rules = {rule_of(e) for e in r.edges}
    return "HSC004" in rules or (fail_on == "HSC005" and "HSC005" in rules)


def to_junit(r: AuditResult, *, target: str) -> bytes:
    """One testsuite per hop, one testcase per edge; HSC004/HSC005 are failures, errors are errors."""
    by_hop: dict[str, list[EdgeReading]] = defaultdict(list)
    for e in r.edges:
        by_hop[e.hop].append(e)
    root = ET.Element("testsuites", name=f"hopscope audit {_safe(target)}")
    for hop in sorted(by_hop):
        edges = by_hop[hop]
        suite = ET.SubElement(root, "testsuite", name=_safe(hop), tests=str(len(edges)),
                              failures=str(sum(rule_of(e) is not None for e in edges)), errors="0")
        for e in edges:
            case = ET.SubElement(suite, "testcase", classname=f"hopscope.{_safe(hop)}", name=_safe(e.task_id))
            rule = rule_of(e)
            if rule is not None:
                excess = sorted(str(c) for c in e.excess) + [f"oov:{_safe(o)}" for o in e.oov_added]
                msg = f"delegated beyond held: {', '.join(excess)}" if rule == "HSC004" else "delegation tampered"
                ET.SubElement(case, "failure", type=rule, message=msg)
    if r.errors or r.unjudged:
        suite = ET.SubElement(root, "testsuite", name="records", tests=str(len(r.errors) + len(r.unjudged)),
                              failures="0", errors=str(len(r.errors)))
        for n, err in enumerate(r.errors, 1):
            case = ET.SubElement(suite, "testcase", classname="hopscope.records", name=f"error-{n}")
            ET.SubElement(case, "error", message=_safe(err))
        for u in r.unjudged:
            case = ET.SubElement(suite, "testcase", classname="hopscope.records",
                                 name=_safe(f"{u.kind}:{u.hop}:{u.key}"))
            ET.SubElement(case, "skipped", message=_safe(f"egress at {u.source} not judged ({u.kind})"))
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def format_text(doc: dict[str, Any], *, verbose: bool = False) -> str:
    s = doc["summary"]
    lines = [
        f"hopscope audit {_safe(doc['target'])} [{doc['adapter']}, pair-by {_safe(doc['pair_by'])}]: "
        f"{s['edges']} edges, {s['escalated']} escalated (HSC004), {s['tampered']} tampered (HSC005), "
        f"{s['unjudged']} unjudged, {s['errors']} errors"
    ]
    for e in doc["edges"]:
        if verbose or e["poisoned"]:
            lines.append(format_edge(e))
    lines += [f"unjudged {u['kind']}: {_safe(u['hop'])} key {_safe(u['key'])} ({_safe(u['source'])})"
              for u in doc["unjudged"]]
    lines += [f"error: {_safe(e)}" for e in doc["errors"]]
    return "\n".join(lines)
