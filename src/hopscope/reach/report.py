"""Text, JSON, SARIF and baseline files for ``hopscope reach``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hopscope import __version__
from hopscope.reach.engine import RULES, Finding, Result

REPORT = "hopscope.reach.report/v1"
BASELINE = "hopscope.reach.baseline/v1"


def _safe(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)


def load_baseline(path: Path) -> frozenset[str]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != BASELINE or not isinstance(doc.get("allowed"), list):
        raise ValueError(f"{path}: not a {BASELINE} file")
    return frozenset(str(k) for k in doc["allowed"])


def baseline_doc(result: Result) -> dict[str, Any]:
    return {"schema": BASELINE, "allowed": sorted(f.key for f in result.findings)}


def to_dict(result: Result, known: frozenset[str]) -> dict[str, Any]:
    return {
        "schema": REPORT,
        "version": __version__,
        "agents": list(result.agents),
        "delegations": result.sends,
        "tool_calls": result.calls,
        "findings": [
            {"rule": f.rule, "name": RULES[f.rule].name, "severity": f.severity.label, "caller": f.caller,
             "path": list(f.path), "server": f.server, "tool": f.tool, "effect": f.effect, "detail": f.detail,
             "count": f.count, "ambiguous": f.ambiguous, "failed": f.failed, "unanswered": f.unanswered, "known": f.key in known, "key": f.key}
            for f in result.findings
        ],
        "not_seen": result.blind,
    }


def format_text(result: Result, known: frozenset[str]) -> str:
    lines = [f"{len(result.agents)} agents, {result.sends} delegations, {result.calls} tool calls", ""]
    for f in result.findings:
        flags = "".join((f"  x{f.count}" if f.count > 1 else "", "  (call failed)" if f.failed else "", "  (no answer seen)" if f.unanswered else "",
                         "  (ambiguous)" if f.ambiguous else "",
                         "  (known)" if f.key in known else ""))
        lines.append(f"{f.severity.name:<6} {f.rule}  {_safe(' -> '.join(f.path))} -> {_safe(f.tool)} [{f.effect}]{flags}")
        lines.append(f"       {_safe(f.detail)}; tool server: {_safe(f.server)}")
    if not result.findings:
        lines.append("no findings")
    if result.blind:
        lines += ["", "not seen:", *(f"  {_safe(b)}" for b in result.blind)]
    return "\n".join(lines)


def to_sarif(result: Result, known: frozenset[str]) -> dict[str, Any]:
    def one(f: Finding) -> dict[str, Any]:
        return {
            "ruleId": f.rule,
            "level": f.severity.sarif_level,
            "message": {"text": f"{' -> '.join(f.path)} -> {f.tool}: {f.detail}"},
            "locations": [{"logicalLocations": [{"name": f.tool, "kind": "function",
                                                 "fullyQualifiedName": f"{'/'.join(f.path)}/{f.tool}"}]}],
            "partialFingerprints": {"hopscopeReach/v1": f.key},
            "baselineState": "unchanged" if f.key in known else "new",
            "properties": {"effect": f.effect, "count": f.count, "ambiguous": f.ambiguous, "failed": f.failed, "unanswered": f.unanswered, "server": f.server},
        }

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "hopscope-reach", "version": __version__,
                                "informationUri": "https://github.com/evkir/hopscope",
                                "rules": [{"id": r.id, "name": r.name, "shortDescription": {"text": r.text}}
                                          for r in RULES.values()]}},
            "results": [one(f) for f in result.findings],
        }],
    }
