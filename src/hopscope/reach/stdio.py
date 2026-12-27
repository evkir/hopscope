"""Tap one stdio MCP server: run the real command, copy bytes both ways, note tools/list and tools/call.

``hopscope record`` puts small shims for ``npx``, ``uvx``, ``python``... first on the agent's PATH; each
one ends up here. If stdin is not a pipe this is not an MCP server, so the real command replaces us.
"""

from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import IO
from urllib.parse import urlsplit

from hopscope.reach.events import EventWriter
from hopscope.reach.sniff import MAX_JSON, McpSession


def server_id(argv: list[str]) -> str:
    """``npx @scope/server``: the command and its first positional. Other arguments may carry secrets."""
    first = next((a for a in argv[1:] if not a.startswith("-")), "")
    if "://" in first:
        u = urlsplit(first)
        first = f"{u.scheme}://{u.hostname or ''}"
    return f"stdio:{Path(argv[0]).name} {first}".rstrip()[:200]


class _Lines:
    def __init__(self, handle) -> None:  # type: ignore[no-untyped-def]
        self._buf, self._handle, self._skip = b"", handle, False

    def feed(self, chunk: bytes) -> None:
        self._buf += chunk
        while (i := self._buf.find(b"\n")) >= 0:
            line, self._buf = self._buf[:i], self._buf[i + 1:]
            if self._skip:
                self._skip = False
                continue
            try:
                msg = json.loads(line)
                for m in msg if isinstance(msg, list) else [msg]:
                    if isinstance(m, dict):
                        self._handle(m)
            except Exception:  # not JSON, or a recording problem: never disturb the server
                continue
        if len(self._buf) > MAX_JSON:
            self._buf, self._skip = b"", True


def _pump(src: int, dst: IO[bytes], lines: _Lines, lock: threading.Lock) -> None:
    try:
        while chunk := os.read(src, 65536):
            with lock:
                lines.feed(chunk)
            dst.write(chunk)
            dst.flush()
    except (BrokenPipeError, OSError, ValueError):
        pass


def _strip_shims(env: dict[str, str]) -> dict[str, str]:
    shims = env.pop("HOPSCOPE_SHIMS", None)
    if shims:
        env["PATH"] = os.pathsep.join(p for p in env.get("PATH", "").split(os.pathsep) if p != shims)
    return env


def main(argv: list[str] | None = None) -> int:
    out, agent, shims, sep, *cmd = sys.argv[1:] if argv is None else argv
    if sep != "--" or not cmd:
        return 2
    env = _strip_shims({**os.environ, "HOPSCOPE_SHIMS": shims})
    if not stat.S_ISFIFO(os.fstat(0).st_mode) and not stat.S_ISSOCK(os.fstat(0).st_mode):
        os.execvpe(cmd[0], cmd, env)
    try:
        session = McpSession(EventWriter(Path(out), agent), server_id(cmd))
    except Exception:  # recording is broken: the agent must still work
        os.execvpe(cmd[0], cmd, env)
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    assert proc.stdin is not None and proc.stdout is not None
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, lambda s, _f: proc.send_signal(s))
    lock = threading.Lock()

    def up() -> None:
        _pump(0, proc.stdin, _Lines(session.request), lock)  # type: ignore[arg-type]
        try:
            proc.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass

    threading.Thread(target=up, daemon=True).start()
    _pump(proc.stdout.fileno(), sys.stdout.buffer, _Lines(session.response), lock)
    code = proc.wait()
    with lock:
        session.close()
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    raise SystemExit(main())
