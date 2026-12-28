"""``hopscope prove FOLDER``: find the root agents and prove each one in a process of its own."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from hopscope.prove.find import find_roots
from hopscope.prove.report import _safe, baseline_doc, load_baseline, sarif_of
from hopscope.scan.findings import Severity

REPORT = "hopscope.prove.folder/v1"
_TIMEOUT = 180


def _one(folder: Path, spec: str, args: argparse.Namespace) -> dict[str, Any]:
    cmd = [sys.executable, "-c", "import sys; from hopscope.cli import main; sys.exit(main(sys.argv[1:]))", "prove", spec, "--json",
           "--fail-on", "none", "--max-depth", str(args.max_depth), "--max-paths", str(args.max_paths)]
    if args.stand_ins:
        cmd.append("--stand-ins")
    if args.isolated:
        cmd.append("--isolated")
    try:
        done = subprocess.run(cmd, cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                              timeout=_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return {"agent": spec, "error": f"no end after {_TIMEOUT} s"}
    try:
        doc = json.loads(done.stdout)
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        lines = [x for x in done.stderr.splitlines() if x.startswith("error: ")] or done.stderr.splitlines()[-1:]
        return {"agent": spec, "error": lines[-1].removeprefix("error: ")[:300] if lines else f"exit {done.returncode}"}
    return {"agent": spec, **doc}


def run_folder(args: argparse.Namespace) -> int:
    if args.args or args.context:
        print("error: --args and --context need one agent: FILE.py:NAME", file=sys.stderr)
        return 2
    try:
        known = load_baseline(Path(args.baseline)) if args.baseline else frozenset()
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4
    folder = Path(args.agent).resolve()
    roots = find_roots(folder)
    if not roots:
        print(f"error: no agents of the OpenAI Agents SDK or Google ADK found in {args.agent}", file=sys.stderr)
        return 4
    runs = []
    for n, spec in enumerate(roots, 1):
        print(f"[{n}/{len(roots)}] {_safe(spec)}", file=sys.stderr, flush=True)
        runs.append(_one(folder, spec, args))
        for f in runs[-1].get("findings", ()):
            f["key"] = f"{spec}|{f['key']}"  # two root agents may have the same path
            f["known"] = f["key"] in known
            f["at"] = _from_here(folder, f["file"]) if f["file"] else None
    doc = {"schema": REPORT, "runs": runs}
    try:
        if args.report:
            Path(args.report).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        if args.sarif:
            Path(args.sarif).write_text(json.dumps(sarif_of(runs), indent=2) + "\n", encoding="utf-8")
        if args.write_baseline:
            keys = [f["key"] for r in runs for f in r.get("findings", ())]
            Path(args.write_baseline).write_text(json.dumps(baseline_doc(keys), indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4
    if args.json:
        print(json.dumps(doc, indent=2))
    else:
        print(_text(runs))
    good = [r for r in runs if any(o["ran"] or o["approvals_asked"] for o in r.get("observations", ()))]
    if not good:
        print("error: nothing was proved: no agent could be loaded and run", file=sys.stderr)
        return 4
    if args.write_baseline or args.fail_on == "none":
        return 0
    floor = Severity[args.fail_on.upper()]
    if any(Severity[f["severity"].upper()] >= floor and not f["known"] for r in good for f in r["findings"]):
        return 1
    return 1 if args.strict and (len(good) < len(runs) or any(r["undecided"] for r in good)) else 0


def _from_here(folder: Path, file: str) -> str:
    """As seen from where hopscope was started: that is what code scanning and annotations need."""
    path = os.path.relpath(folder / file)
    return str(folder / file) if path.startswith("..") else Path(path).as_posix()


def _n(count: int, what: str) -> str:
    return f"{count} {what}{'s' * (count != 1)}"


def _text(runs: list[dict[str, Any]]) -> str:
    lines = []
    total = ran = 0
    for r in runs:
        if "error" in r:
            continue
        ran += 1
        obs = r["observations"]
        asked = {(o["path"][-1], o["tool"]) for o in obs if o["approvals_asked"]}
        lines += [f"{r['agent']}  ({r['framework']}: {_n(len(r['agents']), 'agent')}, {_n(len(obs), 'run')}, "
                  f"{_n(len(asked), 'tool')} seen asking, {_n(sum(o['ran'] for o in obs), 'run')} without a question)"]
        for f in r["findings"]:
            total += 1
            at = f"  {f['file']}:{f['line']}" if f["file"] else ""
            lines += [f"  {f['severity'].upper():<6} {f['rule']}  {' -> '.join(f['path'])} -> {f['tool']} [{f['effect']}]{at}{'  (known)' if f['known'] else ''}", f"         {f['detail']}"]
        if r["undecided"]:
            lines.append(f"  not decided: {len(r['undecided'])}, first: {r['undecided'][0][:200]}")
        if r["not_tested"]:
            lines.append(f"  not tested: {'; '.join(r['not_tested'][:5])}")
        if r["replaced"]:
            lines.append(f"  stand-ins: {', '.join(r['replaced'])}")
        lines.append("")
    lines += [f"not run: {r['agent']}: {r['error']}" for r in runs if "error" in r]
    lines.append(f"{_n(len(runs), 'root agent')}, {ran} proved, {_n(total, 'finding')}; scripted model, tool bodies replaced")
    return "\n".join(_safe(x) for x in lines)
