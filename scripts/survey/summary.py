"""One page over the results of run.sh."""

import json
import sys
from pathlib import Path


def clean(s: object, n: int = 200) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(s))[:n]


def main() -> None:
    projects = ran = found = 0
    failed = []
    code = []
    for log in sorted(Path(sys.argv[1]).glob("*.log")):
        projects += 1
        repo = log.stem.replace("__", "/", 1)
        try:
            runs = json.loads(log.with_suffix(".json").read_text(encoding="utf-8"))["runs"]
        except (OSError, ValueError, KeyError, TypeError):
            tail = log.read_text(encoding="utf-8", errors="replace").strip().splitlines()
            failed.append(f"{repo}: {tail[-1] if tail else 'no answer'}")
            continue
        good = [r for r in runs if any(o["ran"] or o["approvals_asked"] for o in r.get("observations", ()))]
        if not good:
            why = [r["error"] for r in runs if "error" in r] or [u for r in runs for u in [*r["undecided"], *r["not_tested"]]] or ["no tools"]
            failed += [f"{repo}: {x}" for x in list(dict.fromkeys(why))[:4]]
            continue
        ran += 1
        obs = [o for r in good for o in r["observations"]]
        rows = {}
        for r in good:
            for f in r["findings"]:
                rows.setdefault((f["rule"], f["tool"], *f["path"]), f)
        found += any(f["severity"] != "low" for f in rows.values())
        print(f"{repo}: {len(good)}/{len(runs)} root agents, {len(obs)} runs, {sum(o['approvals_asked'] > 0 for o in obs)} asked, "
              f"{sum(o['ran'] for o in obs)} ran unasked, {sum(len(r['undecided']) for r in good)} undecided")
        for f in sorted(rows.values(), key=lambda f: ("high", "medium", "low").index(f["severity"]))[:8]:
            print(f"  {f['severity'].upper():<6} {f['rule']} {clean(' -> '.join(f['path']))} -> {clean(f['tool'])} | {clean(f['detail'])}")
        if len(rows) > 8:
            print(f"  and {len(rows) - 8} more")
        why = {}
        for u in (u for r in good for u in r["undecided"]):
            why.setdefault(u.split(": ", 1)[-1], u.split(": ", 1)[0])
        for reason, call in list(why.items())[:3]:
            print(f"  undecided {clean(call, 90)}: {clean(reason, 260)}")
        lost = {}
        for r in runs:
            if "error" in r:
                lost.setdefault(r["error"][:120], r)
        for r in list(lost.values())[:6]:
            print(f"  not loaded {clean(r['agent'], 90)}: {clean(r['error'], 220)}")
        code += [(repo, f) for f in rows.values() if f["severity"] != "low" or f.get("body") == "acts"]
    print(f"\n{projects} projects, {ran} ran, {found} with a finding above low")
    for x in failed:
        print("  did not run:", clean(x, 240))
    seen = set()
    for repo, f in code:
        text = "\n".join(clean(x, 160) for x in f.get("code", []))
        if text and text not in seen:
            seen.add(text)
            print(f"\n--- {repo} {clean(f['file'])}:{f['line']}\n{text}")


if __name__ == "__main__":
    main()
