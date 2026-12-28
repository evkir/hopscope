"""Pick public projects whose agents can really do something without being asked.

Searches GitHub code, reads each archive in memory and parses it; nothing is unpacked, imported or run. A project is
kept if an agent has a tool that runs code or is hard to undo, makes an outside call in its own source, and is not gated.
Usage: python scripts/survey/find.py LIST [--stars N] [--max N]
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import re
import subprocess
import sys
import tarfile
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from hopscope.prove.body import read_function
from hopscope.reach.effect import effect_of, hard_to_undo

PAUSE = 7  # GitHub allows 10 code searches a minute
_FRAMEWORKS = ("google.adk FunctionTool", "google.adk LlmAgent", "agents function_tool Runner")
_ACTIONS = ("requests.post", "httpx", "smtplib", "subprocess", "stripe", "boto3", "slack_sdk", "kubernetes", "paramiko", "gmail send")
_GATES = ("require_confirmation=True", "needs_approval=True function_tool", "needs_approval handoffs", "request_confirmation tool_context")
_NOT_APPS = re.compile(r"^(google|openai|googlecloudplatform|evkir)/|awesome|course|tutorial|bootcamp|workshop|lesson|learn|cookbook|agents-python|adk-(python|docs|samples)", re.I)
_SKIP = re.compile(r"(^|/)(\.[^/]+|venv|env|site-packages|node_modules|tests?|fixtures|evals|docs|vendor|third_party)/|(^|/)test_[^/]*$|agents-python|adk-python")
_AGENTS = frozenset({"Agent", "LlmAgent"})
_MAX_ARCHIVE, _MAX_FILES, _MAX_FILE = 60_000_000, 200_000_000, 400_000


def gh(*args: str, limit: int = 20_000_000, timeout: int = 120) -> bytes:
    done = subprocess.run(["gh", *args], capture_output=True, timeout=timeout, check=False)
    if done.returncode or len(done.stdout) > limit:
        raise OSError(done.stderr.decode("utf-8", "replace").strip()[:200] or "answer too big")
    return done.stdout


def _name(e: ast.AST | None) -> str:
    return e.id if isinstance(e, ast.Name) else e.attr if isinstance(e, ast.Attribute) else ""


def look(archive: bytes) -> dict[str, object]:
    funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    tools: set[str] = set()
    gated: set[str] = set()
    agents = total = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r|gz") as tar:
        for m in tar:
            total += m.size
            if total > _MAX_FILES:
                break
            path = m.name.partition("/")[2]
            if not m.isfile() or not path.endswith(".py") or m.size > _MAX_FILE or _SKIP.search(path):
                continue
            text = tar.extractfile(m).read().decode("utf-8", "replace")  # type: ignore[union-attr]
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue
            uses = "google.adk" in text or re.search(r"^\s*from agents import", text, re.MULTILINE)
            for n in ast.walk(tree):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    funcs.setdefault(n.name, n)
                    for d in n.decorator_list:
                        if _name(d.func if isinstance(d, ast.Call) else d) == "function_tool":
                            tools.add(n.name)
                            if isinstance(d, ast.Call) and _gate(d):
                                gated.add(n.name)
                elif uses and isinstance(n, ast.Call):
                    if _name(n.func) in _AGENTS:
                        agents += 1
                        given = next((k.value for k in n.keywords if k.arg == "tools"), None)
                        tools |= {_name(x) for x in ast.walk(given) if isinstance(x, (ast.Name, ast.Attribute))} if given else set()
                    elif _name(n.func) in ("FunctionTool", "function_tool") and (n.args or n.keywords):
                        name = _name(n.args[0] if n.args else next((k.value for k in n.keywords if k.arg == "func"), None))
                        tools.add(name)
                        if _gate(n):
                            gated.add(name)
    free = []
    for t in sorted((tools & set(funcs)) - gated):
        does, call = read_function(funcs[t])
        if does == "acts" and (effect_of(t, {}) == "exec" or hard_to_undo(t)):
            free.append(f"{t} ({call})")
    return {"agents": agents, "gated": sorted(gated - {""}), "free": free}


def _gate(call: ast.Call) -> bool:
    return any(k.arg in ("require_confirmation", "needs_approval") and not (isinstance(k.value, ast.Constant) and not k.value.value) for k in call.keywords)


def clean(s: object, n: int = 160) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(s))[:n]


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("list")
    p.add_argument("--stars", type=int, default=3, help="fewest stars (default 3)")
    p.add_argument("--max", type=int, default=250, help="most projects to read (default 250)")
    a = p.parse_args(argv)
    names: set[str] = set()
    queries = [*_GATES, *(f"{f} {x}" for f in _FRAMEWORKS for x in _ACTIONS)]
    for i, q in enumerate(queries, 1):
        print(f"\rsearch {i}/{len(queries)}, {len(names)} projects", end="", file=sys.stderr, flush=True)
        for _ in range(3):
            try:
                out = gh("search", "code", *q.split(), "--language", "python", "--limit", "100", "--json", "repository", "--jq", ".[].repository.nameWithOwner")
                names |= {x for x in out.decode().split() if not _NOT_APPS.search(x)}
                break
            except (OSError, subprocess.TimeoutExpired):
                time.sleep(PAUSE * 5)
        time.sleep(PAUSE)

    def about(repo: str) -> dict[str, object] | None:
        try:
            d = json.loads(gh("api", f"repos/{repo}"))
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None
        return None if d["fork"] or d["archived"] or d["stargazers_count"] < a.stars or d["size"] > 150_000 or d["pushed_at"] < "2026-03" else d

    def read(d: dict[str, object]) -> dict[str, object] | None:
        repo = str(d["full_name"])
        try:
            sha = json.loads(b'"' + gh("api", f"repos/{repo}/commits/HEAD", "--jq", ".sha").strip() + b'"')
            return {"repo": repo, "sha": sha, "stars": d["stargazers_count"], **look(gh("api", f"repos/{repo}/tarball/{sha}", limit=_MAX_ARCHIVE))}
        except (OSError, ValueError, tarfile.TarError, EOFError, subprocess.TimeoutExpired):
            return None

    with ThreadPoolExecutor(8) as pool:
        known = sorted((d for d in pool.map(about, sorted(names)) if d), key=lambda d: -int(str(d["stargazers_count"])))
        print(f"\n{len(names)} projects found, {len(known)} with {a.stars}+ stars, active in 2026; reading {min(len(known), a.max)}", file=sys.stderr)
        rows = [r for r in pool.map(read, known[:a.max]) if r]
    hits = sorted((r for r in rows if r["free"] and r["agents"]), key=lambda r: (not r["gated"], -int(str(r["stars"]))))
    Path(a.list).write_text("".join(f"{r['repo']} {r['sha']}\n" for r in hits[:40]), encoding="utf-8")
    print(f"{len(rows)} read, {len(hits)} with a tool that acts without a gate, {sum(bool(r['gated']) for r in hits)} of them gate another tool")
    for r in hits[:40]:
        print(f"{clean(r['repo'])} *{r['stars']} agents={r['agents']} gated={clean(', '.join(r['gated']), 90) or '-'} free={clean(', '.join(r['free']))}")  # type: ignore[arg-type]


if __name__ == "__main__":
    main()
