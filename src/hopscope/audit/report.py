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
#: Rules each ``--fail-on`` level fails on: escalation (claim or token), then also tampering and
#: claims beyond their token.
GATES: dict[str, frozenset[str]] = {
    "HSC004": frozenset({"HSC004", "HSC006"}),
    "HSC005": frozenset({"HSC004", "HSC005", "HSC006", "HSC007"}),
    "none": frozenset(),
}


def _safe(s: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in s)


def rule_of(e: EdgeReading) -> str | None:
    """HSC004 when the hop escalated, HSC005 when it only tampered (exclusive, as in SARIF)."""
    if e.escalated:
        return "HSC004"
    return "HSC005" if e.poisoned else None


def _token_rules(r: AuditResult) -> list[tuple[str, ...]]:
    return [t.rules for t in r.tokens] if r.token_format is not None else [()] * len(r.edges)


def rules_of(r: AuditResult) -> list[set[str]]:
    """Per edge, every rule it triggers (claim and token)."""
    return [{x for x in (rule_of(e), *t) if x} for e, t in zip(r.edges, _token_rules(r), strict=True)]


def summary(r: AuditResult) -> dict[str, int]:
    rules = [rule_of(e) for e in r.edges]
    tokens = _token_rules(r)
    return {
        "observations": r.observations,
        "edges": len(r.edges),
        "escalated": rules.count("HSC004"),
        "tampered": rules.count("HSC005"),
        "token_escalated": sum("HSC006" in t for t in tokens),
        "claim_beyond_token": sum("HSC007" in t for t in tokens),
        "terminal": len(r.terminal),
        "unjudged": len(r.unjudged),
        "errors": len(r.errors),
    }


def to_dict(r: AuditResult, *, version: str, adapter: str, pair_by: str, target: str) -> dict[str, Any]:
    from hopscope.audit.tokens import token_to_dict

    tokens = [token_to_dict(t) for t in r.tokens] if r.token_format is not None else [None] * len(r.edges)
    return {
        "schema": SCHEMA,
        "version": version,
        "target": target,
        "adapter": adapter,
        "pair_by": pair_by,
        "token": r.token_format,
        "summary": summary(r),
        "edges": [{**edge_to_dict(e, target=target), "rule": rule_of(e), "candidates": n, "token": t}
                  for e, n, t in zip(r.edges, r.candidates or [1] * len(r.edges), tokens, strict=True)],
        "unjudged": [{"kind": u.kind, "hop": u.hop, "key": u.key, "source": u.source} for u in r.unjudged],
        "errors": list(r.errors),
    }


def failed(r: AuditResult, *, fail_on: str, require_complete: bool) -> bool:
    """Gate verdict. Errors always fail; unjudged egress fails only with ``require_complete``."""
    if fail_on not in FAIL_ON:
        raise ValueError(f"fail_on must be one of {', '.join(FAIL_ON)}")
    if r.errors or (require_complete and r.unjudged):
        return True
    hit: set[str] = set().union(*rules_of(r)) if r.edges else set()
    return bool(hit & GATES[fail_on])


def to_junit(r: AuditResult, *, target: str) -> bytes:
    """One testsuite per hop, one testcase per edge; HSC004/HSC005 are failures, errors are errors."""
    by_hop: dict[str, list[tuple[EdgeReading, Any]]] = defaultdict(list)
    for e, t in zip(r.edges, r.tokens if r.token_format is not None else [None] * len(r.edges), strict=True):
        by_hop[e.hop].append((e, t))
    root = ET.Element("testsuites", name=f"hopscope audit {_safe(target)}")
    for hop in sorted(by_hop):
        edges = by_hop[hop]
        failing = [(e, t) for e, t in edges if rule_of(e) or (t is not None and t.rules)]
        suite = ET.SubElement(root, "testsuite", name=_safe(hop), tests=str(len(edges)),
                              failures=str(len(failing)), errors="0")
        for e, t in edges:
            case = ET.SubElement(suite, "testcase", classname=f"hopscope.{_safe(hop)}", name=_safe(e.task_id))
            msgs: list[tuple[str, str]] = []
            rule = rule_of(e)
            if rule is not None:
                excess = sorted(str(c) for c in e.excess) + [f"oov:{_safe(o)}" for o in e.oov_added]
                msgs.append((rule, f"delegated beyond held: {', '.join(excess)}" if rule == "HSC004"
                             else "delegation tampered"))
            if t is not None and t.rules:
                from hopscope.audit.tokens import token_to_dict

                d = token_to_dict(t)
                msgs += [(x, _safe(token_message(d, x))) for x in t.rules]
            if msgs:
                order = ("HSC006", "HSC004", "HSC007", "HSC005")
                msgs.sort(key=lambda m: order.index(m[0]))
                ET.SubElement(case, "failure", type=msgs[0][0], message="; ".join(f"{k}: {m}" for k, m in msgs))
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


def token_message(t: dict[str, Any], rule: str | None = None) -> str:
    """Text of a token finding (``token_to_dict`` form): one rule, or every rule it triggers."""
    out: list[str] = []
    if "HSC006" in t["rules"] and rule in (None, "HSC006"):
        parts = [*(f"adds {x}" for x in t["added"]), *(f"grants {c}" for c in t["excess"]), *t["widened"], *t["chain"]]
        out.append("token escalation: " + "; ".join(parts))
    if "HSC007" in t["rules"] and rule in (None, "HSC007"):
        out.append("claim beyond token: " + ", ".join(t["claim_beyond"]))
    return " | ".join(out)


def _token_line(e: dict[str, Any]) -> str:
    t = e["token"]
    return f"token {_safe(e['hop'])} {_safe(e['task_id'])} {'+'.join(t['rules'])} {_safe(token_message(t))}"


def format_text(doc: dict[str, Any], *, verbose: bool = False) -> str:
    s = doc["summary"]
    head = (
        f"hopscope audit {_safe(doc['target'])} [{doc['adapter']}, pair-by {_safe(doc['pair_by'])}]: "
        f"{s['edges']} edges, {s['escalated']} escalated (HSC004), {s['tampered']} tampered (HSC005), "
    )
    if doc.get("token"):
        head += (f"{s['token_escalated']} token escalated (HSC006), "
                 f"{s['claim_beyond_token']} claim beyond token (HSC007), ")
    lines = [head + f"{s['unjudged']} unjudged, {s['errors']} errors"]
    for e in doc["edges"]:
        if verbose or e["poisoned"]:
            lines.append(format_edge(e))
        if e.get("token") and e["token"]["rules"]:
            lines.append(_token_line(e))
    lines += [f"unjudged {u['kind']}: {_safe(u['hop'])} key {_safe(u['key'])} ({_safe(u['source'])})"
              for u in doc["unjudged"]]
    lines += [f"error: {_safe(e)}" for e in doc["errors"]]
    return "\n".join(lines)


def token_sarif_results(r: AuditResult, *, target: str) -> list[dict[str, Any]]:
    """SARIF results for HSC006/HSC007, located like the claim results (``target/hop/task``)."""
    from hopscope.audit.tokens import token_to_dict
    from hopscope.report.sarif import LEVELS

    out: list[dict[str, Any]] = []
    if r.token_format is None:
        return out
    for e, t in zip(r.edges, r.tokens, strict=True):
        d = token_to_dict(t)
        hop, task = _safe(e.hop), _safe(e.task_id)
        out += [{
            "ruleId": rule,
            "level": LEVELS[rule],
            "message": {"text": f"{hop} (task {task}): {_safe(token_message(d, rule))}"},
            "locations": [{"logicalLocations": [{"name": hop, "fullyQualifiedName": f"{target}/{hop}/{task}",
                                                  "kind": "module"}]}],
            "properties": {"target": target, "hop": hop, "task_id": task, "token": d},
        } for rule in t.rules]
    return out
