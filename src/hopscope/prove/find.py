"""Find the root agents of a project by reading its source. Nothing is imported here."""

from __future__ import annotations

import ast
import re
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

_AGENTS = frozenset({"Agent", "LlmAgent", "SequentialAgent", "ParallelAgent", "LoopAgent"})
_SKIP = re.compile(r"(^|/)(\.[^/]+|venv|env|site-packages|node_modules|build|dist|tests?)/|(^|/)(test_[^/]*|conftest\.py|setup\.py)$")
_MAX_FILE = 400_000


@dataclass(slots=True)
class _Agent:
    file: _File
    call: ast.Call
    var: str
    func: str
    owner: str
    below: set[int] = field(default_factory=set)


class _File:
    def __init__(self, path: str, tree: ast.AST) -> None:
        self.path = path
        self.vars: dict[str, ast.expr] = {}
        #: call, variable, function, class around it
        self.calls: list[tuple[ast.Call, str, str, str]] = []
        self.agents = self._uses_agents(tree)
        self._walk(tree, "", "")

    @staticmethod
    def _uses_agents(tree: ast.AST) -> bool:
        for n in ast.walk(tree):
            names = {a.name for a in n.names} if isinstance(n, (ast.Import, ast.ImportFrom)) else set()
            if isinstance(n, ast.ImportFrom) and not n.level and ((n.module or "").startswith("google.adk") or n.module == "agents"):
                return True
            if isinstance(n, ast.Import) and any(m == "agents" or m.startswith("google.adk") for m in names):
                return True
        return False

    def _walk(self, node: ast.AST, func: str, owner: str) -> None:
        for n in ast.iter_child_nodes(node):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._walk(n, func or n.name, owner)
                continue
            if isinstance(n, ast.ClassDef):
                self._walk(n, func, owner or n.name)
                continue
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                    if name := _last(t):
                        self.vars.setdefault(name, n.value)
                        if isinstance(n.value, ast.Call):
                            self.calls.append((n.value, name, func, owner))
            if isinstance(n, ast.Call):
                self.calls.append((n, "", func, owner))
            self._walk(n, func, owner)


def _last(e: ast.AST | None) -> str:
    if isinstance(e, ast.Name):
        return e.id
    if isinstance(e, ast.Attribute):
        return e.attr
    if isinstance(e, (ast.Subscript, ast.Await)):
        return _last(e.value)
    return ""


def _parts(e: ast.expr | None, f: _File, depth: int = 0) -> Iterator[ast.expr]:
    if e is None or depth > 6:
        return
    if isinstance(e, (ast.List, ast.Tuple)):
        for x in e.elts:
            yield from _parts(x, f, depth + 1)
    elif isinstance(e, ast.Starred):
        yield from _parts(e.value, f, depth + 1)
    elif isinstance(e, ast.BinOp):
        yield from _parts(e.left, f, depth + 1)
        yield from _parts(e.right, f, depth + 1)
    elif isinstance(e, ast.Name) and isinstance(v := f.vars.get(e.id), (ast.List, ast.Tuple, ast.BinOp, ast.Call)):
        yield e
        yield from _parts(v, f, depth + 1)
    else:
        yield e


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def find_roots(folder: Path) -> list[str]:
    """``FILE.py:NAME`` of every agent that no other agent uses, relative to ``folder``."""
    files: list[_File] = []
    for p in sorted(folder.rglob("*.py")):
        rel = p.relative_to(folder).as_posix()
        if _SKIP.search(rel) or p.is_symlink() or not p.is_file() or p.stat().st_size > _MAX_FILE:
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                f = _File(rel, ast.parse(p.read_text(encoding="utf-8", errors="replace")))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        if f.agents:
            files.append(f)
    agents: list[_Agent] = []
    seen: set[int] = set()
    for f in files:
        for call, var, func, owner in f.calls:
            if id(call) not in seen and _last(call.func) in _AGENTS:
                seen.add(id(call))
                agents.append(_Agent(f, call, var, func, owner))

    def which(e: ast.expr | None, f: _File) -> int | None:
        if isinstance(e, ast.Call):
            for i, a in enumerate(agents):
                if a.call is e:
                    return i
            if _last(e.func) in ("AgentTool", "handoff"):
                return which(_kw(e, "agent") or (e.args[0] if e.args else None), f)
            if isinstance(e.func, ast.Attribute) and e.func.attr == "as_tool":
                return which(e.func.value, f)
            name = _last(e.func)
        else:
            name = _last(e)
        hits = [i for i, a in enumerate(agents) if name and name in (a.var, a.func)]
        return next((i for i in hits if agents[i].file is f), hits[0] if hits else None)

    for a in agents:
        for key in ("tools", "sub_agents", "handoffs"):
            for e in _parts(_kw(a.call, key), a.file):
                if (hit := which(e, a.file)) is not None and agents[hit] is not a:
                    a.below.add(hit)
    used = {i for a in agents for i in a.below}
    out = []
    for i, a in enumerate(agents):
        name = a.func or a.var or "(run)"  # written straight into a call at the top of a script
        if i not in used and (not a.owner or a.func):
            out.append(f"{a.file.path}:{a.owner + '.' if a.owner else ''}{name}")
    return list(dict.fromkeys(out))
