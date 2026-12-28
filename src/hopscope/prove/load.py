"""Find the agent named on the command line and the adapter that understands it."""

from __future__ import annotations

import importlib
import inspect
import sys
from pathlib import Path
from typing import Any

from hopscope.prove.model import Adapter


class LoadError(ValueError):
    pass


def load_object(spec: str, *, call_classes: bool = False) -> Any:
    """``path/to/app.py:name`` or ``package.module:name``. A function without required arguments is called."""
    target, sep, attr = spec.rpartition(":")
    if not sep or not target or not attr:
        raise LoadError("give it as FILE.py:NAME or package.module:NAME")
    where, file = str(Path.cwd()), None
    if target.endswith(".py"):
        file = Path(target).resolve()
        if not file.is_file():
            raise LoadError(f"{target}: no such file")
        parts, folder = [file.stem], file.parent
        while (folder / "__init__.py").is_file():  # so that relative imports work
            parts.insert(0, folder.name)
            folder = folder.parent
        if parts[-1] == "__init__":
            parts.pop()
        target, where = ".".join(parts), str(folder)
    for p in (str(Path.cwd()), where):
        if p in sys.path:
            sys.path.remove(p)
        sys.path.insert(0, p)
    try:
        obj: Any = importlib.import_module(target)
    except (Exception, SystemExit) as exc:
        raise LoadError(f"importing {target} failed: {type(exc).__name__}: {exc}") from exc
    if file is not None and Path(getattr(obj, "__file__", None) or "/").resolve() != file:
        raise LoadError(f"another module is already called {target}; rename the file or give package.module:NAME")
    for name in attr.split("."):
        try:
            obj = getattr(obj, name)
        except AttributeError as exc:
            raise LoadError(f"{target} has no {attr}") from exc
    if inspect.isfunction(obj) or (inspect.isclass(obj) and call_classes):
        required = [p.name for p in inspect.signature(obj).parameters.values()
                    if p.default is p.empty and p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
        if required:
            raise LoadError(f"{attr} needs {', '.join(required)}; give a function without required arguments")
        try:
            obj = obj()
        except Exception as exc:
            raise LoadError(f"{attr}() failed: {type(exc).__name__}: {exc}") from exc
        if inspect.iscoroutine(obj):
            obj.close()
            raise LoadError(f"{attr} is async; give an agent or a plain function that returns one")
    return obj


def adapter_for(obj: Any, context: Any = None) -> Adapter:
    modules = {c.__module__.split(".")[0] if not c.__module__.startswith("google.adk") else "google.adk" for c in type(obj).__mro__}
    try:
        if "google.adk" in modules:
            from hopscope.prove.adk import AdkAdapter

            return AdkAdapter(obj, context)
        if "agents" in modules:
            from hopscope.prove.openai_agents import OpenAIAdapter

            return OpenAIAdapter(obj, context)
    except ImportError as exc:
        raise LoadError(f"this version of the agent framework is not supported: {exc}") from exc
    raise LoadError(f"{type(obj).__module__}.{type(obj).__name__} is not an agent of OpenAI Agents SDK or Google ADK")
