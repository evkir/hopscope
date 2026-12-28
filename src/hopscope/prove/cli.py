"""``hopscope prove``."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import sys
from pathlib import Path
from typing import Any


def add_parser(sub: Any) -> None:
    p = sub.add_parser("prove", help="show which actions your agents take with nobody asked (OpenAI Agents SDK, Google ADK)",
                       description="Imports your agents, so run it on your own project only. The model is scripted and tool bodies are "
                                   "replaced: no keys, no model calls, no tool effects.")
    p.add_argument("agent", metavar="FOLDER|FILE.py:NAME", help="a project folder (finds its root agents), or one root agent: FILE.py:NAME or package.module:NAME")
    p.add_argument("--stand-ins", action="store_true",
                   help="load the project without its dependencies: missing packages and variables get inert stand-ins, which are listed")
    p.add_argument("--isolated", action="store_true",
                   help="do not refuse files, processes and connections to the project's callbacks; only in a throwaway container without network")
    p.add_argument("--args", action="append", default=[], metavar="TOOL=JSON", help="arguments for a tool, if approval depends on them (repeatable)")
    p.add_argument("--context", metavar="FILE.py:NAME", help="run context (OpenAI Agents SDK) or session state dict (ADK), if your code reads it; "
                                                             "a class or function is called without arguments")
    p.add_argument("--fail-on", choices=("low", "medium", "high", "none"), default="medium",
                   help="exit 1 on a finding at or above this severity that is not in the baseline (default medium)")
    p.add_argument("--strict", action="store_true", help="also exit 1 if a call could not be decided")
    p.add_argument("--baseline", metavar="FILE", help="findings you accept")
    p.add_argument("--write-baseline", metavar="FILE", help="accept everything found now and write it to FILE")
    p.add_argument("--json", action="store_true", help="print hopscope.prove.report/v1")
    p.add_argument("--report", metavar="FILE", help="also write the JSON report to FILE")
    p.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0")
    p.add_argument("--max-depth", type=int, default=6, metavar="N", help="longest chain of hand-overs to follow (default 6)")
    p.add_argument("--max-paths", type=int, default=200, metavar="N", help="most paths to follow (default 200)")


def _given(items: list[str]) -> dict[str, dict[str, Any]]:
    out = {}
    for item in items:
        name, sep, raw = item.partition("=")
        value = json.loads(raw) if sep else None
        if not name or not isinstance(value, dict):
            raise ValueError(f"--args {item}: give TOOL={{...}}")
        out[name] = value
    return out


def run_prove(args: argparse.Namespace) -> int:
    from hopscope.prove.load import LoadError, adapter_for, load_object, load_with_stand_ins
    from hopscope.prove.report import baseline_doc, format_text, load_baseline, to_dict, to_sarif
    from hopscope.prove.run import prove
    from hopscope.scan.findings import Severity

    try:
        given = _given(args.args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.max_depth < 1 or args.max_paths < 1:
        print("error: --max-depth and --max-paths must be >= 1", file=sys.stderr)
        return 2
    if Path(args.agent).is_dir():
        from hopscope.prove.folder import run_folder

        return run_folder(args)
    was = logging.root.manager.disable
    if args.isolated:
        from hopscope.prove.guard import isolated

        isolated()
    try:
        known = load_baseline(Path(args.baseline)) if args.baseline else frozenset()
        with contextlib.redirect_stdout(sys.stderr):  # what the project prints must not end up in the report
            context = load_object(args.context, call_classes=True) if args.context else None
            replaced: list[str] = []
            if args.stand_ins:
                obj, replaced = load_with_stand_ins(args.agent, Path.cwd())
            else:
                obj = load_object(args.agent)
            adapter = adapter_for(obj, context)
            logging.disable(logging.CRITICAL)
            result = asyncio.run(prove(adapter, given=given, depth=args.max_depth, limit=args.max_paths))
            result.replaced = replaced
        if args.write_baseline:
            Path(args.write_baseline).write_text(json.dumps(baseline_doc(f.key for f in result.findings), indent=2) + "\n", encoding="utf-8")
        if args.report:
            Path(args.report).write_text(json.dumps({"agent": args.agent, **to_dict(result, known)}, indent=2) + "\n", encoding="utf-8")
        if args.sarif:
            Path(args.sarif).write_text(json.dumps(to_sarif(result, known), indent=2) + "\n", encoding="utf-8")
    except (LoadError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4
    finally:
        logging.disable(was)
    if unknown := sorted(set(given) - {t for tools in result.graph.tools.values() for t in tools}):
        print(f"error: --args for unknown tool: {', '.join(unknown)}", file=sys.stderr)
        return 2
    print(json.dumps(to_dict(result, known), indent=2) if args.json else format_text(result, known))
    if not any(o.outcome.fired or o.outcome.asked for o in result.seen):
        print("error: nothing was proved: no tool could be reached", file=sys.stderr)
        return 4
    if args.write_baseline or args.fail_on == "none":
        return 0
    if args.strict and result.undecided:
        return 1
    floor = Severity[args.fail_on.upper()]
    return 1 if any(f.severity >= floor and f.key not in known for f in result.findings) else 0
