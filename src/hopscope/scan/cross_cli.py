"""``hopscope scan-cross-tenant``: does a token narrowed to one team still mutate another team's agent?"""

from __future__ import annotations

import argparse
import json as jsonlib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from hopscope.scan.cross_tenant import format_report, result_to_dict, result_to_sarif, scan_cross_tenant, tenant
from hopscope.scan.findings import Severity, worst
from hopscope.targets import TargetRefused


def add_parser(sub: Any) -> None:
    p = sub.add_parser("scan-cross-tenant",
                       help="ask a gateway whether a token narrowed to one team still mutates another team's agent")
    p.add_argument("--gateway", required=True, metavar="URL",
                   help="base URL of the gateway, for example http://127.0.0.1:4444")
    p.add_argument("--token", action="append", required=True, metavar="LABEL=JWT",
                   help="a token you already hold, under a name of your choosing; give it twice or more")
    p.add_argument("--teams", action="append", default=[], metavar="LABEL=ID[,ID]",
                   help="the team scope of that token, when it is not to be read from the token's own claim")
    p.add_argument("--allow-remote", action="store_true", help="only for systems you are authorised to test")
    p.add_argument("--json", action="store_true", help="print hopscope.scan.cross-tenant/v1 JSON")
    p.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0")
    p.add_argument("--fail-on", choices=("low", "medium", "high"), default="high",
                   help="exit 1 when a finding at or above this severity is present (default: high)")


def _pairs(values: Iterable[str], flag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in values:
        label, sep, rest = item.partition("=")
        if not sep or not label:
            raise ValueError(f"{flag} wants LABEL=VALUE, got {item!r}")
        out[label] = rest
    return out


def run_cross_tenant(args: argparse.Namespace) -> int:
    try:
        tokens = _pairs(args.token, "--token")
        overrides = {k: tuple(x for x in v.split(",") if x) for k, v in _pairs(args.teams, "--teams").items()}
    except ValueError as exc:
        print(exc)
        return 2
    if unknown := sorted(set(overrides) - set(tokens)):
        print(f"--teams names a token that was not given: {', '.join(unknown)}")
        return 2
    if len(tokens) < 2:
        print("give at least two tokens, one for each tenant, so one can be checked against the other")
        return 2
    tenants = [tenant(label, token, overrides.get(label)) for label, token in tokens.items()]
    try:
        result = scan_cross_tenant(args.gateway, tenants, allow_remote=args.allow_remote)
    except TargetRefused as exc:
        print(f"refused: {exc}")
        return 2
    if args.sarif:
        Path(args.sarif).write_text(jsonlib.dumps(result_to_sarif(result), indent=2) + "\n", encoding="utf-8")
    print(jsonlib.dumps(result_to_dict(result), indent=2) if args.json else format_report(result))
    top = worst(list(result.findings))
    return 1 if top is not None and top >= Severity[args.fail_on.upper()] else 0
