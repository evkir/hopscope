"""Text, JSON, SARIF and baseline files for ``hopscope prove``."""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from hopscope import __version__
from hopscope.prove.body import source
from hopscope.prove.model import RULES, Finding, Result
from hopscope.scan.findings import Severity

REPORT = "hopscope.prove.report/v1"
BASELINE = "hopscope.prove.baseline/v1"
_CODE_LINES = 40


def _safe(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)


def _where(f: Finding) -> tuple[str, int] | None:
    if not f.tool.file or not f.tool.line or f.tool.file.startswith("<"):
        return None
    path = os.path.relpath(f.tool.file)
    return (path if not path.startswith("..") else f.tool.file, f.tool.line)


def load_baseline(path: Path) -> frozenset[str]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != BASELINE or not isinstance(doc.get("allowed"), list):
        raise ValueError(f"{path}: not a {BASELINE} file")
    return frozenset(str(k) for k in doc["allowed"])


def baseline_doc(keys: Iterable[str]) -> dict[str, Any]:
    return {"schema": BASELINE, "allowed": sorted(set(keys))}


def to_dict(result: Result, known: frozenset[str]) -> dict[str, Any]:
    return {
        "schema": REPORT,
        "version": __version__,
        "framework": result.framework,
        "agents": sorted(result.graph.tools),
        "paths": [list(p) for p in result.paths],
        "runs": len(result.seen),
        "findings": [
            {"rule": f.rule, "name": RULES[f.rule].name, "severity": f.severity.label, "path": list(f.path), "tool": f.tool.name,
             "effect": f.tool.effect, "gate": {"agent": f.gate_agent, "tool": f.gate_tool}, "detail": f.detail,
             "file": (_where(f) or (None, None))[0], "line": (_where(f) or (None, None))[1],
             "at": (_where(f) or (None, None))[0], "known": f.key in known, "key": f.key,
             "body": f.body, "code": source(f.tool.file, f.tool.line, _CODE_LINES)}
            for f in result.findings
        ],
        "observations": [
            {"path": list(o.path), "tool": o.tool.name, "arguments": o.label, "approvals_asked": o.outcome.asked,
             "ran": o.outcome.fired, "request_reached_the_caller": bool(o.outcome.asked) and not o.outcome.unheard, "error": o.outcome.error}
            for o in result.seen
        ],
        "ungated": [{"path": list(p), "tool": t.name, "effect": t.effect} for p, t in result.ungated],
        "undecided": result.undecided,
        "not_tested": result.graph.untested,
        "truncated": result.truncated,
        "replaced": result.replaced,
    }


def format_text(result: Result, known: frozenset[str]) -> str:
    n = len(result.graph.tools)
    lines = [f"{n} agent{'s' * (n != 1)}, {len(result.paths)} path{'s' * (len(result.paths) != 1)}, {len(result.seen)} runs on "
             f"{result.framework}; scripted model, tool bodies replaced", ""]
    for f in result.findings:
        lines.append(f"{f.severity.name:<6} {f.rule}  {_safe(' -> '.join(f.path))} -> {_safe(f.tool.name)} [{f.tool.effect}]"
                     f"{'  (known)' if f.key in known else ''}")
        lines.append(f"       {_safe(f.detail)}")
        if (at := _where(f)) is not None:
            lines.append(f"       {_safe(at[0])}:{at[1]}")
    if not result.findings:
        if not any(o.outcome.asked for o in result.seen):
            lines.append("no tool was seen asking for approval, so there is no gate to bypass")
        elif result.undecided:
            lines.append(f"no bypass seen, {len(result.undecided)} not decided")
        else:
            lines.append("every approval gate seen held on every path")
    for title, rows in (
        ("runs without approval anywhere:", [f"{' -> '.join(p)} -> {t.name} [{t.effect}]" for p, t in result.ungated]),
        ("not decided:", result.undecided),
        ("stand-ins for what is not installed here:", [", ".join(result.replaced)] if result.replaced else []),
        ("not tested:", result.graph.untested + (["more paths than the limit; see --max-paths and --max-depth"] if result.truncated else [])),
    ):
        if rows:
            lines += ["", title, *(f"  {_safe(r)}" for r in rows)]
    return "\n".join(lines)


def to_sarif(result: Result, known: frozenset[str]) -> dict[str, Any]:
    return sarif_of([to_dict(result, known)])


def sarif_of(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """From ``to_dict`` documents, so that one agent and a folder of them are written alike."""
    def one(f: dict[str, Any], framework: str) -> dict[str, Any]:
        path = f["path"]
        location: dict[str, Any] = {"logicalLocations": [{"name": f["tool"], "kind": "function",
                                                          "fullyQualifiedName": f"{'/'.join(path)}/{f['tool']}"}]}
        if f["at"]:
            location["physicalLocation"] = {"artifactLocation": {"uri": Path(f["at"]).as_posix()}, "region": {"startLine": f["line"]}}
        return {
            "ruleId": f["rule"],
            "level": Severity[f["severity"].upper()].sarif_level,
            "message": {"text": f"{' -> '.join(path)} -> {f['tool']}: {f['detail']}"},
            "locations": [location],
            "partialFingerprints": {"hopscopeProve/v1": f["key"]},
            "baselineState": "unchanged" if f["known"] else "new",
            "properties": {"effect": f["effect"], "gateAgent": f["gate"]["agent"], "gateTool": f["gate"]["tool"], "framework": framework},
        }

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "hopscope-prove", "version": __version__, "informationUri": "https://github.com/evkir/hopscope",
                                "rules": [{"id": r.id, "name": r.name, "shortDescription": {"text": r.text}} for r in RULES.values()]}},
            "results": [one(f, r["framework"]) for r in runs for f in r.get("findings", ())],
        }],
    }
