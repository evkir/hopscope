"""Text, ``hopscope.scan/v1`` JSON and SARIF. Card text is attacker-controlled and sanitised for the terminal."""

from __future__ import annotations

from typing import Any

from hopscope import __version__
from hopscope.scan.findings import RULES, Severity
from hopscope.scan.scanner import ScanResult

SCHEMA = "hopscope.scan/v1"


def _safe(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text)


def result_to_dict(result: ScanResult) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "version": __version__,
        "agents": [
            {"name": r.card.name, "url": r.url, "declares_auth": r.declares_auth, "access": r.access.access,
             "access_detail": r.access.why,
             "powers": [{"kind": p.kind, "critical": p.critical, "evidence": p.evidence} for p in r.powers]}
            for r in result.readings
        ],
        "findings": [f.to_dict() for f in result.findings],
        "errors": [{"url": e.url, "reason": e.reason} for e in result.errors],
    }


def format_report(result: ScanResult) -> str:
    lines: list[str] = []
    for r in result.readings:
        lines.append(f"{_safe(r.card.name)}  {_safe(r.url)}")
        lines.append(f"  auth declared: {'yes' if r.declares_auth else 'no'}; without a credential: {r.access.access}")
        if r.powers:
            lines.append("  card mentions: " + ", ".join(f'{p.kind} ("{_safe(p.evidence)}")' for p in r.powers))
    lines += [f"error  {_safe(e.url)}: {_safe(e.reason)}" for e in result.errors]
    lines.append("")
    lines += [f"{f.severity.name:<6} {f.rule}  {_safe(f.agent)}: {_safe(f.detail)}" for f in result.findings]
    if result.readings and not result.findings:
        lines.append("no findings")
    n = {s: sum(f.severity is s for f in result.findings) for s in Severity}
    lines.append(f"{len(result.readings)} agents: {n[Severity.HIGH]} high, {n[Severity.MEDIUM]} medium, {n[Severity.LOW]} low")
    return "\n".join(lines)


def result_to_sarif(result: ScanResult) -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "hopscope-scan", "version": __version__,
                                "informationUri": "https://github.com/evkir/hopscope",
                                "rules": [{"id": r.id, "name": r.name, "shortDescription": {"text": r.text}} for r in RULES]}},
            "results": [
                {"ruleId": f.rule, "level": f.severity.sarif_level, "message": {"text": f"{f.agent}: {f.detail}"},
                 "locations": [{"logicalLocations": [{"name": f.agent, "fullyQualifiedName": f.url, "kind": "module"}]}]}
                for f in result.findings
            ],
        }],
    }
