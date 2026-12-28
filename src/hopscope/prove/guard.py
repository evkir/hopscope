"""Refuse real side effects while the agents run under a script.

Tool bodies are already replaced. What is left of the project's code (functions that decide on approval, callbacks)
runs for real, so Python-level connections, processes and file changes are refused. Native extensions that open
sockets themselves are outside its sight.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

_REFUSED = frozenset({
    "socket.connect", "socket.sendto", "socket.getaddrinfo", "socket.gethostbyname", "subprocess.Popen", "os.system",
    "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty", "os.remove", "os.rename", "os.mkdir", "os.rmdir",
    "os.link", "os.symlink", "os.truncate", "os.chmod", "os.chown", "shutil.rmtree", "shutil.move", "shutil.copyfile",
    "sqlite3.connect",
})
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


class Refused(PermissionError):
    pass


class _State:
    installed = False
    log: list[str] | None = None
    off = False


def _hook(event: str, args: tuple[Any, ...]) -> None:
    log = _State.log
    if log is None:
        return
    if event == "open":
        path, _, flags = args
        if not isinstance(flags, int) or not flags & _WRITE_FLAGS or path == os.devnull or isinstance(path, int):
            return
        if str(path).endswith(".pyc") or ".pyc." in str(path):  # import cache: refused quietly
            raise Refused(f"hopscope prove refused to write {path}")
        what = f"write {path}"
    elif event in _REFUSED:
        what = event
    else:
        return
    log.append(what)
    raise Refused(f"hopscope prove refused: {what}")


def isolated() -> None:
    """This process runs in a throwaway container: let the project's code touch files and start processes."""
    _State.off = True


@contextmanager
def no_side_effects() -> Iterator[list[str]]:
    if _State.off:
        yield []
        return
    if not _State.installed:
        sys.addaudithook(_hook)
        _State.installed = True
    outer, log = _State.log, []
    _State.log = log
    try:
        yield log
    finally:
        _State.log = outer
