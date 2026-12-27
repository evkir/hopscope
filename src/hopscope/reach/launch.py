"""``hopscope record``: start an agent with its HTTP and stdio MCP traffic tapped, code unchanged."""

from __future__ import annotations

import asyncio
import os
import shlex
import shutil
import signal
import sys
import tempfile
from pathlib import Path

from hopscope.reach.events import EventWriter
from hopscope.reach.proxy import Proxy, origin

DEFAULT_WRAP = ("npx", "uvx", "uv", "node", "python", "python3", "deno", "bunx", "docker")


def write_shims(directory: Path, names: tuple[str, ...], *, out: Path, agent: str, path: str) -> None:
    for name in names:
        real = shutil.which(name, path=path)
        if real is None or os.sep in name:
            continue
        cmd = [sys.executable, "-I", "-m", "hopscope.reach.stdio", str(out), agent, str(directory), "--", real]
        shim = directory / name
        shim.write_text(f'#!/bin/sh\nexec {shlex.join(cmd)} "$@"\n', encoding="utf-8")
        shim.chmod(0o700)


def child_env(env: dict[str, str], port: int, shims: Path) -> dict[str, str]:
    out = {k: v for k, v in env.items() if k.lower() not in ("http_proxy", "https_proxy", "no_proxy")}
    url = f"http://127.0.0.1:{port}"
    out |= {"HTTP_PROXY": url, "http_proxy": url, "HTTPS_PROXY": url, "https_proxy": url, "NO_PROXY": "",
            "no_proxy": "", "NODE_USE_ENV_PROXY": "1", "PATH": f"{shims}{os.pathsep}{env.get('PATH', '')}"}
    return out


async def record(cmd: list[str], *, agent: str, out: Path, serves: list[str], wrap: tuple[str, ...]) -> int:
    out = out.resolve()
    writer = EventWriter(out, agent)
    writer.write("agent", serves=[origin(u) for u in serves])
    env = dict(os.environ)
    path = env.get("PATH", "")
    exe = shutil.which(cmd[0], path=path)
    if exe is None:
        raise FileNotFoundError(f"{cmd[0]}: command not found")

    def parent(name: str) -> str | None:
        return env.get(name) or env.get(name.lower()) or None

    proxy = Proxy(writer, parent_http=parent("HTTP_PROXY"), parent_https=parent("HTTPS_PROXY"))
    port = await proxy.start()
    with tempfile.TemporaryDirectory(prefix="hopscope-shims-") as tmp:
        shims = Path(tmp)
        write_shims(shims, wrap, out=out, agent=agent, path=path)
        proc = await asyncio.create_subprocess_exec(exe, *cmd[1:], env=child_env(env, port, shims))
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, lambda s=sig: proc.returncode is None and proc.send_signal(s))
        code = await proc.wait()
        await proxy.stop()
    return code if code >= 0 else 128 - code
