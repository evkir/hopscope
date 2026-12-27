"""``hopscope record`` and ``hopscope reach``."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any


def add_parsers(sub: Any) -> None:
    r = sub.add_parser("record", help="run an agent and record its A2A and MCP traffic; its code does not change")
    r.add_argument("--agent", required=True, help="name of this agent in the report")
    r.add_argument("--out", required=True, metavar="DIR", help="events directory, shared by all agents of the system")
    r.add_argument("--serves", action="append", default=[], metavar="URL", help="where other agents reach it (repeatable)")
    r.add_argument("--wrap", default=None, metavar="CMDS",
                   help="comma-separated launchers of stdio MCP servers to tap (default: npx,uvx,uv,node,python,...; none: off)")
    r.add_argument("cmd", nargs=argparse.REMAINDER, metavar="-- COMMAND", help="how you normally start the agent")
    a = sub.add_parser("reach", help="what each agent got done through others that it cannot do itself")
    a.add_argument("events", nargs="+", help="directories or files written by hopscope record")
    a.add_argument("--fail-on", choices=("low", "medium", "high", "none"), default="medium",
                   help="exit 1 on a finding at or above this severity that is not in the baseline (default medium)")
    a.add_argument("--baseline", metavar="FILE", help="reach you accept; only what is new can fail the run")
    a.add_argument("--write-baseline", metavar="FILE", help="accept everything found now and write it to FILE")
    a.add_argument("--json", action="store_true", help="print hopscope.reach.report/v1")
    a.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0")


def run_record(args: argparse.Namespace) -> int:
    from hopscope.reach.events import ReachError
    from hopscope.reach.launch import DEFAULT_WRAP, record

    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        print("error: give the agent's command after --", file=sys.stderr)
        return 2
    wrap = DEFAULT_WRAP if args.wrap is None else tuple(w for w in args.wrap.split(",") if w and w != "none")
    try:
        return asyncio.run(record(cmd, agent=args.agent, out=Path(args.out), serves=args.serves, wrap=wrap))
    except (ReachError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4


def run_reach(args: argparse.Namespace) -> int:
    from hopscope.reach.engine import analyse
    from hopscope.reach.events import ReachError, read_events
    from hopscope.reach.report import baseline_doc, format_text, load_baseline, to_dict, to_sarif
    from hopscope.scan.findings import Severity

    try:
        known = load_baseline(Path(args.baseline)) if args.baseline else frozenset()
        result = analyse(read_events([Path(p) for p in args.events]))
        if args.write_baseline:
            Path(args.write_baseline).write_text(json.dumps(baseline_doc(result), indent=2) + "\n", encoding="utf-8")
        if args.sarif:
            Path(args.sarif).write_text(json.dumps(to_sarif(result, known), indent=2) + "\n", encoding="utf-8")
    except (ReachError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4
    print(json.dumps(to_dict(result, known), indent=2) if args.json else format_text(result, known))
    if not result.sends or not result.calls:
        print("error: nothing to judge: no delegation or no tool call was recorded", file=sys.stderr)
        return 4
    if args.write_baseline or args.fail_on == "none":
        return 0
    floor = Severity[args.fail_on.upper()]
    return 1 if any(f.severity >= floor and f.key not in known for f in result.findings) else 0
