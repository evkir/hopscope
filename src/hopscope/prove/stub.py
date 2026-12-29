"""Load a project without its dependencies: a missing package becomes an inert stand-in.

Tool bodies never run under ``prove``, so most of what a project installs is not needed. Only imports made by the
project's own files are replaced, never those of an agent framework, and everything replaced is reported.
"""

from __future__ import annotations

import builtins
import contextlib
import functools
import importlib.abc
import importlib.machinery
import inspect
import json
import os
import re
import sys
import types
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_REAL = ("google.adk", "google.genai", "agents", "openai", "hopscope", "pydantic")
_PLACEHOLDER = "1"
_ENV_IN_TEXT = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b")
_ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]+")


class _Base:
    def __init__(self, *_: Any, **__: Any) -> None:
        pass


class Stub:
    """Accepts any use and does nothing. As a decorator it returns what it decorates."""

    def __init__(self, name: str) -> None:
        self.__dict__["_stub"] = name

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return Stub(f"{self._stub}.{name}")

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        if len(args) == 1 and not kwargs and (inspect.isfunction(args[0]) or inspect.isclass(args[0])):
            return args[0]
        return Stub(f"{self._stub}()")

    def __mro_entries__(self, _bases: Any) -> tuple[type, ...]:
        return (_Base,)

    def __iter__(self) -> Iterator[Any]:
        return iter(())

    def __getitem__(self, _key: Any) -> Any:
        return Stub(f"{self._stub}[]")

    def __setattr__(self, _name: str, _value: Any) -> None:
        pass

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *_: Any) -> None:
        pass

    def __or__(self, other: Any) -> Any:
        return Any

    __ror__ = __or__

    def __add__(self, other: Any) -> Any:
        return other

    __radd__ = __iadd__ = __add__

    def __truediv__(self, _other: Any) -> Any:
        return self

    __rtruediv__ = __truediv__

    def _same(self, *_: Any) -> Any:
        return self

    __sub__ = __rsub__ = __mul__ = __rmul__ = __mod__ = __neg__ = __floordiv__ = _same

    def __setitem__(self, _key: Any, _value: Any) -> None:
        pass

    def __contains__(self, _item: Any) -> bool:
        return False

    def __await__(self) -> Iterator[Any]:
        return self
        yield  # an awaitable that is ready at once

    def __aiter__(self) -> Any:
        return self

    async def __anext__(self) -> Any:
        raise StopAsyncIteration

    async def __aenter__(self) -> Any:
        return self

    async def __aexit__(self, *_: Any) -> None:
        pass

    def __fspath__(self) -> str:
        return "stand-in"

    def __str__(self) -> str:
        return _PLACEHOLDER

    def __format__(self, spec: str) -> str:
        for value in (_PLACEHOLDER, float(_PLACEHOLDER), int(_PLACEHOLDER)):
            with contextlib.suppress(ValueError):
                return format(value, spec)
        return _PLACEHOLDER

    def __int__(self) -> int:
        return int(_PLACEHOLDER)

    def __repr__(self) -> str:
        return f"<stand-in {self._stub}>"


class _Module(types.ModuleType):
    def __getattr__(self, name: str) -> Any:
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return Stub(f"{self.__name__}.{name}")


class _Finder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, file: Path, base: Path) -> None:
        self.base = base
        self.folders = [p for p in file.parents if p == base or base in p.parents]
        self.replaced: set[str] = set()

    def _asked_by_project(self) -> bool:
        frame = sys._getframe(2)
        while frame is not None and "importlib" in frame.f_code.co_filename:
            frame = frame.f_back  # type: ignore[assignment]
        if frame is None:
            return False
        try:
            return Path(frame.f_code.co_filename).resolve().is_relative_to(self.base)
        except (OSError, ValueError):
            return False

    def find_spec(self, name: str, path: Sequence[str] | None, target: Any = None) -> Any:
        parent = sys.modules.get(name.rpartition(".")[0])
        if not isinstance(parent, _Module):
            if any(name == r or name.startswith(r + ".") or r.startswith(name + ".") for r in _REAL) or not self._asked_by_project():
                return None
            if "." not in name:
                for folder in self.folders:  # a package of the project itself, rooted above the agent's file
                    if (folder / f"{name}.py").is_file() or (folder / name).is_dir():
                        sys.path.append(str(folder))
                        return importlib.machinery.PathFinder.find_spec(name, [str(folder)])
            elif (where := getattr(parent, "__file__", None)) and Path(where).resolve().is_relative_to(self.base):
                return None  # the project's own module is missing: say so
        self.replaced.add(name)
        return importlib.machinery.ModuleSpec(name, self, is_package=True)

    def create_module(self, spec: Any) -> types.ModuleType:
        return _Module(spec.name)

    def exec_module(self, module: types.ModuleType) -> None:
        pass


@contextmanager
def stand_ins(file: Path, base: Path) -> Iterator[_Finder]:
    finder = _Finder(file, base)
    sys.meta_path.append(finder)
    try:
        yield finder
    finally:
        sys.meta_path.remove(finder)


def fill_env(exc: BaseException) -> str | None:
    """A variable the project insists on gets a placeholder. Returns its name."""
    if isinstance(exc, KeyError) and exc.args and isinstance(exc.args[0], str) and _ENV_NAME.fullmatch(exc.args[0]):
        names = [exc.args[0]]
    elif isinstance(exc, (ValueError, RuntimeError, OSError, AssertionError)) and re.search(r"environment|env\b|\.env|must be set|not set|API key", str(exc), re.IGNORECASE):
        names = _ENV_IN_TEXT.findall(str(exc))
    else:
        names = []
    for name in names:
        if name not in os.environ:
            os.environ[name] = _PLACEHOLDER
            return name
    return None


def fill_import(exc: BaseException) -> str | None:
    """An installed package lacks a part the project wants (another version, an extra). Returns what was filled in."""
    name, part = getattr(exc, "name", None), getattr(exc, "name_from", None)
    if not isinstance(exc, ImportError) or not name or any(name == r or name.startswith(r + ".") for r in _REAL):
        return None
    if part and (mod := sys.modules.get(name)) is not None:
        if hasattr(mod, part):
            return None
        setattr(mod, part, Stub(f"{name}.{part}"))
        return f"{name}.{part}"
    if isinstance(sys.modules.get(name), _Module):
        return None
    sys.modules[name] = _Module(name)
    sys.modules[name].__path__ = []
    return name


class Captured(BaseException):
    """The project was about to run this agent."""

    def __init__(self, agent: Any) -> None:
        super().__init__("agent captured")
        self.agent = agent


_SESSION = frozenset("add add_all begin commit connection delete execute flush get get_one merge query refresh rollback scalar scalars stream".split())
_TEXT = frozenset({"instruction", "instructions", "description", "global_instruction", "handoff_description"})


def _plain(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Frameworks check types: a stand-in given as the model or a text becomes a plain string, other settings are dropped."""
    out = {}
    for key, value in kwargs.items():
        if not isinstance(value, Stub):
            out[key] = value
        elif key in _TEXT or key in ("model", "name"):
            out[key] = "stand_in"
        elif key in ("tools", "handoffs", "sub_agents"):
            out[key] = []
    return out


def _own_agents(file: Path, base: Path) -> bool:
    """Many ADK projects keep their code in ``agents``; importing the SDK of that name would take the place of it."""
    text = file.read_text(encoding="utf-8", errors="replace") if file.is_file() else ""
    if "google.adk" not in text and re.search(r"^\s*(from agents import|import agents\b)", text, re.MULTILINE):
        return False
    return any((p / "agents").is_dir() or (p / "agents.py").is_file() for p in file.parents if p == base or base in p.parents)


@contextmanager
def capture_runs(file: Path, base: Path) -> Iterator[list[str]]:
    """While active, starting a run raises :class:`Captured`, ``input()`` answers, and agents accept stand-ins.

    Yields what was stood in for on the way.
    """
    undo: list[tuple[Any, str, Any]] = []
    used: list[str] = []

    def put(owner: Any, name: str, value: Any) -> None:
        undo.append((owner, name, owner.__dict__[name]))
        setattr(owner, name, value)

    def tolerant(cls: Any) -> None:
        real = cls.__init__

        @functools.wraps(real)
        def init(self: Any, *args: Any, **kwargs: Any) -> None:
            real(self, *args, **_plain(kwargs))

        if "__init__" in cls.__dict__:
            put(cls, "__init__", init)
        else:
            cls.__init__ = init
            undo.append((cls, "__init__", None))

    def offline(cls: Any) -> None:
        """The client is never used: the model is a script. It must only not fail on a stand-in or a missing key."""
        real = cls.__init__

        @functools.wraps(real)
        def init(self: Any, *args: Any, **kwargs: Any) -> None:
            kwargs = {k: v for k, v in kwargs.items() if not isinstance(v, Stub)}
            if not kwargs.get("api_key"):
                kwargs["api_key"] = "stand_in"
            real(self, *args, **kwargs)

        put(cls, "__init__", init)

    def openai_run(_cls: Any, starting_agent: Any = None, *_: Any, **kw: Any) -> Any:
        raise Captured(kw.get("starting_agent", starting_agent))

    def adk_run(self: Any, *_: Any, **__: Any) -> Any:
        raise Captured(self.agent)

    with contextlib.suppress(ImportError):
        if _own_agents(file, base):
            raise ImportError("agents is a module of the project, not the OpenAI SDK")
        import agents

        for name in ("run", "run_sync", "run_streamed"):
            put(agents.Runner, name, classmethod(openai_run))
        tolerant(agents.Agent)
    with contextlib.suppress(ImportError):
        from google.adk.agents import LlmAgent
        from google.adk.runners import Runner

        for name in ("run", "run_async"):
            put(Runner, name, adk_run)
        tolerant(LlmAgent)
    def no_database(name: str) -> Any:
        def method(*_: Any, **__: Any) -> Any:
            if "database session" not in used:
                used.append("database session")
            return Stub(f"session.{name}()")

        return method

    with contextlib.suppress(ImportError):  # installed or not, the tables and rows of the project are not here
        from sqlalchemy.ext.asyncio import AsyncSession
        from sqlalchemy.orm import Session

        for cls in (Session, AsyncSession):
            for name in _SESSION & set(cls.__dict__):
                put(cls, name, no_database(name))
    with contextlib.suppress(ImportError):
        import openai

        for client in (openai.OpenAI, openai.AsyncOpenAI):
            offline(client)
    in_json = json.JSONEncoder.default
    put(json.JSONEncoder, "default", lambda self, o: str(o) if isinstance(o, Stub) else in_json(self, o))
    put(builtins, "input", lambda *_: "x")
    try:
        yield used
    finally:
        for owner, name, value in reversed(undo):
            if value is None:
                delattr(owner, name)
            else:
                setattr(owner, name, value)


def argument(name: str, annotation: object) -> Any:
    """Something to call a project's function with."""
    kind = annotation if isinstance(annotation, str) else getattr(annotation, "__name__", str(annotation))
    kind = kind.lower()
    if "model" in name or kind == "str":
        return "stand_in"
    for word, value in (("bool", True), ("int", 1), ("float", 1.0), ("list", []), ("dict", {})):
        if kind.startswith(word):
            return value
    return Stub(name)


def blank(cls: type) -> Any:
    """An instance whose constructor did not run: methods are real, whatever it would have stored is a stand-in."""

    def missing(_self: Any, name: str) -> Any:
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return Stub(name)

    return object.__new__(type(cls.__name__, (cls,), {"__getattr__": missing}))


def forget(base: Path) -> None:
    """Drop half-loaded project modules before the next attempt."""
    for name, mod in list(sys.modules.items()):
        where = getattr(mod, "__file__", None)
        if where and Path(where).resolve().is_relative_to(base):
            del sys.modules[name]
