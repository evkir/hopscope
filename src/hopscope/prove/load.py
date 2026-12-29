"""Find the agent named on the command line and the adapter that understands it."""

from __future__ import annotations

import asyncio
import importlib
import inspect
import itertools
import re
import signal
import sys
import threading
from pathlib import Path
from typing import Any

from hopscope.prove.model import Adapter


class LoadError(ValueError):
    pass


_CALL_TIMEOUT = 60
_MAX_ITEMS = 50


def load_with_stand_ins(spec: str, base: Path) -> tuple[Any, list[str]]:
    """Like :func:`load_object`, for a project whose dependencies are not installed. Also returns what was replaced.

    If the name is a function, it is called with stand-in arguments; the agent is the one it returns or the first it runs.
    """
    from hopscope.prove.stub import Captured, capture_runs, fill_env, fill_import, forget, stand_ins

    base = base.resolve()
    file = Path(spec.rpartition(":")[0])
    filled: list[str] = []
    with stand_ins(file.resolve(), base) as finder, capture_runs(file.resolve(), base) as used:
        while True:
            given: list[str] = []
            try:
                obj = _find(spec)
                obj = _bound(spec, getattr(obj, "__wrapped__", obj) if not callable(obj) else obj, given)
                if inspect.isfunction(obj) or inspect.ismethod(obj):
                    obj = _agent_from(obj, given)
            except Captured as got:
                obj = got.agent
                given.append("agent taken from a run the project starts")
            except LoadError as exc:
                cause = exc.__cause__
                name = None
                if cause is not None and len(filled) < 50:
                    name = f"${v}" if (v := fill_env(cause)) else fill_import(cause)
                if name is None:
                    raise
                filled.append(name)
                forget(base)
                continue
            return obj, sorted({n.split(".")[0] for n in finder.replaced}) + filled + given + used


def _bound(spec: str, obj: Any, given: list[str]) -> Any:
    """``Class.method``: bind it to an instance made without its constructor."""
    from hopscope.prove.stub import blank

    where, _, attr = spec.rpartition(":")
    if "." not in attr or not inspect.isfunction(obj):
        return obj
    owner = _find(f"{where}:{attr.rpartition('.')[0]}")
    if not inspect.isclass(owner) or isinstance(inspect.getattr_static(owner, obj.__name__, None), staticmethod):
        return obj
    try:
        this = blank(owner)
    except TypeError as exc:
        raise LoadError(f"{owner.__name__} cannot be made without its constructor: {exc}") from exc
    given.append(f"{owner.__name__} made without its constructor")
    return obj.__get__(this)


def _is_agent(obj: Any) -> bool:
    return any(c.__module__.startswith(("google.adk.agents", "google.adk.apps")) or c.__module__ == "agents.agent" for c in type(obj).__mro__)


def _agent_from(func: Any, given: list[str]) -> Any:
    """Call a function of the project, without side effects, until it returns or runs an agent."""
    from hopscope.prove.guard import no_side_effects
    from hopscope.prove.stub import argument

    args: list[Any] = []
    kwargs: dict[str, Any] = {}
    for p in inspect.signature(func).parameters.values():
        if p.default is not p.empty or p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            continue
        value = argument(p.name, p.annotation)
        given.append(f"argument {p.name}")
        if p.kind is p.KEYWORD_ONLY:
            kwargs[p.name] = value
        else:
            args.append(value)

    async def wait(this: Any) -> Any:
        return await this

    async def first_items(this: Any) -> list[Any]:
        items = []
        async for one in this:  # a streaming endpoint starts its run when it is read
            items.append(one)
            if len(items) >= _MAX_ITEMS:
                break
        return items

    def late(*_: Any) -> None:
        raise TimeoutError(f"no agent after {_CALL_TIMEOUT} s")

    alarm = hasattr(signal, "SIGALRM") and threading.current_thread() is threading.main_thread()
    before = signal.signal(signal.SIGALRM, late) if alarm else None
    refused: list[str] = []
    try:
        if alarm:
            signal.alarm(_CALL_TIMEOUT)
        with no_side_effects() as refused:
            got = func(*args, **kwargs)
            if inspect.isgenerator(got):
                got = list(itertools.islice(got, _MAX_ITEMS))
            elif inspect.isasyncgen(got):
                got = asyncio.run(first_items(got))
            elif inspect.isawaitable(got):
                got = asyncio.run(wait(got))
    except (Exception, SystemExit) as exc:
        why = f"; refused: {', '.join(dict.fromkeys(refused))}" if refused else ""
        raise LoadError(f"{func.__name__}() failed: {type(exc).__name__}: {exc}{why}") from exc
    finally:
        if alarm:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, before)
    for one in got.values() if isinstance(got, dict) else got if isinstance(got, (tuple, list)) else [got]:
        if _is_agent(one):
            return one
    said = next((s for one in reversed(got) if (s := _error_in(one))), "") if isinstance(got, list) else _error_in(got)
    raise LoadError(f"{func.__name__}() neither returned nor ran an agent{'; it said: ' + said if said else ''}") from (RuntimeError(said) if said else None)


def _error_in(answer: Any) -> str:
    """Streaming endpoints catch their errors and send them to the client as text."""
    text = answer if isinstance(answer, str) else str(answer) if isinstance(answer, dict) else ""
    return " ".join(text.split())[:300] if re.search(r"error|exception|fail", text, re.IGNORECASE) else ""


def _taken(name: str, file: Path) -> bool:
    if name in sys.stdlib_module_names:
        return True
    there = getattr(sys.modules.get(name), "__file__", None)
    return name in sys.modules and Path(there or "/").resolve() != file


def _find(spec: str) -> Any:
    """Import the module and look the name up."""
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
        if len(parts) == 1 and file.stem != "__init__" and _taken(parts[0], file):  # logging.py: name it from the folder above
            parts.insert(0, folder.name)
            folder = folder.parent
        target, where = ".".join(parts), str(folder)
    for p in (str(Path.cwd()), where):
        if p in sys.path:
            sys.path.remove(p)
        sys.path.insert(0, p)
    try:
        obj: Any = _import(target, file)
    except (Exception, SystemExit) as exc:
        raise LoadError(f"importing {target} failed: {type(exc).__name__}: {exc}") from exc
    if file is not None and Path(getattr(obj, "__file__", None) or "/").resolve() != file:
        raise LoadError(f"another module is already called {target}; rename the file or give package.module:NAME")
    for name in attr.split("."):
        try:
            obj = getattr(obj, name)
        except AttributeError as exc:
            raise LoadError(f"{target} has no {attr}") from exc
    return obj


def load_object(spec: str, *, call_classes: bool = False) -> Any:
    """``path/to/app.py:name`` or ``package.module:name``. A function without required arguments is called."""
    obj = _find(spec)
    attr = spec.rpartition(":")[2]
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


def _import(target: str, file: Path | None) -> Any:
    """A folder without ``__init__.py`` whose files import each other relatively is still a package."""
    up = file.parent if file is not None else None
    while True:
        try:
            return importlib.import_module(target)
        except ImportError as exc:
            if up is None or up.parent == up or target.count(".") > 5 or "relative import" not in str(exc):
                raise
            sys.modules.pop(target, None)
            target, up = f"{up.name}.{target}", up.parent
            sys.path.insert(0, str(up))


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
