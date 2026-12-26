"""The HTTP side of ``hopscope record``: a loopback forward proxy that belongs to one agent.

Whatever comes through this port was sent by that agent, so the caller of every request is known
without a change to its code or its messages. ``http://`` is read; ``https://`` is tunnelled
untouched and only its host is noted, so a report can say what it could not see.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from hopscope.reach.events import EventWriter
from hopscope.reach.sniff import (
    CREDENTIAL_HEADERS,
    GET_METHODS,
    IDLE_STATES,
    MAX_JSON,
    SEND_METHODS,
    McpSession,
    SseParser,
    messages,
    task_state,
)

log = logging.getLogger(__name__)
HEAD_LIMIT = 256 << 10
_HOP = frozenset({"connection", "proxy-connection", "keep-alive", "proxy-authorization", "accept-encoding", "expect",
                  "upgrade", "te", "trailer"})
_REST_SEND = (":send", ":stream", ":sendStream")


def origin(url: str) -> str:
    """``host:port`` with every loopback spelling as ``localhost``."""
    u = urlsplit(url if "://" in url else f"http://{url}")
    host = (u.hostname or "").lower()
    if host in ("127.0.0.1", "::1", "0.0.0.0", "::"):
        host = "localhost"
    return f"{host}:{u.port or (443 if u.scheme == 'https' else 80)}"


@dataclass
class Head:
    first: list[str]
    headers: list[tuple[str, str]]

    def get(self, name: str) -> str | None:
        return next((v for k, v in self.headers if k.lower() == name), None)


async def _read_head(r: asyncio.StreamReader) -> Head | None:
    try:
        raw = await r.readuntil(b"\r\n\r\n")
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        return None
    lines = raw[:-4].decode("latin-1").split("\r\n")
    return Head(lines[0].split(" ", 2), [(k.strip(), v.strip()) for k, _, v in (ln.partition(":") for ln in lines[1:])])


async def _body(r: asyncio.StreamReader, head: Head, *, until_eof: bool) -> AsyncIterator[tuple[bytes, bytes]]:
    """Yield (bytes on the wire, decoded payload) for a message body."""
    if (head.get("transfer-encoding") or "").lower().endswith("chunked"):
        while True:
            line = await r.readuntil(b"\n")
            size = int(line.split(b";")[0].strip() or b"0", 16)
            if size == 0:
                tail = line
                while (t := await r.readuntil(b"\n")) not in (b"\r\n", b"\n"):
                    tail += t
                yield tail + t, b""
                return
            data = await r.readexactly(size)
            yield line + data + await r.readuntil(b"\n"), data
    elif (length := head.get("content-length")) is not None:
        left = int(length)
        while left > 0:
            data = await r.read(min(left, 65536))
            if not data:
                raise ConnectionError("body cut short")
            left -= len(data)
            yield data, data
    elif until_eof:
        while data := await r.read(65536):
            yield data, data


class Exchange:
    """What one request/response pair means. Every method is fail-open."""

    def __init__(self, tap: Proxy, method: str, url: str, head: Head) -> None:
        self.tap, self.url, self.head, self.http = tap, url, head, method
        self.t0 = time.time()
        self.kind: str | None = None
        self.session: McpSession | None = None
        self.task: str | None = None
        self.state: str | None = None
        self.method = ""
        self._raw = b""
        self._sse: SseParser | None = None
        self.status = 0
        cred = next((v for h in CREDENTIAL_HEADERS if (v := head.get(h))), None)
        name = next((h for h in CREDENTIAL_HEADERS if head.get(h)), "")
        self.auth = {"via": name, "fp": tap.writer.fingerprint(cred)} if cred else None

    def request(self, raw: bytes) -> None:
        path = urlsplit(self.url).path
        for m in messages(raw):
            name = m.get("method")
            if m.get("jsonrpc") == "2.0" and name in SEND_METHODS:
                self.kind, self.method = "send", str(name)
            elif m.get("jsonrpc") == "2.0" and name in GET_METHODS:
                self.kind = "get"
            elif m.get("jsonrpc") == "2.0" and name in ("tools/list", "tools/call"):
                self.kind = "mcp"
                if self.session is None:
                    self.session = self.tap.legacy.get(self.url) or McpSession(self.tap.writer, _server(self.url))
                self.session.request(m, self.auth)
        if self.kind is None and self.http == "POST" and "/message" in path and path.endswith(_REST_SEND):
            self.kind, self.method = "send", path.rsplit("/", 1)[-1]

    def response(self, status: int, head: Head) -> None:
        self.status = status
        if (head.get("content-type") or "").lower().startswith("text/event-stream"):
            self._sse = SseParser(self._event)

    def feed(self, data: bytes) -> None:
        if self._sse is not None:
            self._sse.feed(data)
        elif self.kind and len(self._raw) <= MAX_JSON:
            self._raw += data

    def _event(self, event: str, data: bytes) -> None:
        if event == "endpoint" and self.http == "GET":  # MCP HTTP+SSE: answers to that URL arrive here
            url = urljoin(self.url, data.decode("latin-1").strip())
            self.session = self.tap.legacy[url] = McpSession(self.tap.writer, _server(self.url), self.auth)
            return
        for m in messages(data):
            self._answer(m)

    def _answer(self, m: dict[str, Any]) -> None:
        if self.session is not None:
            self.session.response(m)
        if self.kind in ("send", "get"):
            if "error" in m:
                self.state = self.state or "failed"
            task, state = task_state(m.get("result", m))
            self.task, self.state = task or self.task, state or self.state

    def finish(self) -> None:
        for m in messages(self._raw):
            self._answer(m)
        to = self.url.split("?")[0]
        if self.kind == "send":
            self.tap.writer.write("send", to=to, t0=self.t0, t1=time.time(), method=self.method, task=self.task,
                                  state=self.state, status=self.status, auth=self.auth)
        elif self.kind == "get" and self.task and self.state in IDLE_STATES:
            self.tap.writer.write("task", to=to, task=self.task, state=self.state, t=time.time())
        if self.session is not None and self.tap.legacy.get(self.url) is not self.session:
            self.session.close()


def _server(url: str) -> str:
    return f"http://{origin(url)}{urlsplit(url).path.rstrip('/')}"


class Proxy:
    def __init__(self, writer: EventWriter, *, parent_http: str | None = None, parent_https: str | None = None) -> None:
        self.writer, self.parent_http, self.parent_https = writer, parent_http, parent_https
        self.legacy: dict[str, McpSession] = {}
        self._opaque: set[str] = set()
        self._server: asyncio.Server | None = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._client, "127.0.0.1", 0, limit=HEAD_LIMIT)
        return int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        for s in self.legacy.values():
            self._safe(s.close)

    @staticmethod
    def _safe(fn: Callable[..., Any], *args: Any) -> None:
        try:
            fn(*args)
        except Exception:  # a recording problem never breaks the agent
            log.warning("hopscope record: could not read an exchange", exc_info=True)

    async def _client(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        up: asyncio.StreamWriter | None = None
        try:
            head = await _read_head(r)
            if head is None or len(head.first) != 3:
                return
            if head.first[0] == "CONNECT":
                await self._tunnel(head, r, w)
                return
            url = head.first[1]
            if not url.startswith("http://"):
                w.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                return
            up = await self._forward(head, url, r, w)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            for s in (up, w):
                if s is not None:
                    s.close()
                    with contextlib.suppress(Exception):
                        await s.wait_closed()

    async def _open(self, url: str, parent: str | None) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, bool]:
        host, port = origin(url).rsplit(":", 1)
        real = urlsplit(url).hostname or host
        if parent and host != "localhost":
            p = urlsplit(parent if "://" in parent else f"http://{parent}")
            r, w = await asyncio.open_connection(p.hostname, p.port or 80, limit=HEAD_LIMIT)
            return r, w, True
        if real in ("0.0.0.0", "::"):
            real = "localhost"
        r, w = await asyncio.open_connection(real, int(port), limit=HEAD_LIMIT)
        return r, w, False

    async def _tunnel(self, head: Head, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        target = head.first[1]
        if target not in self._opaque:
            self._opaque.add(target)
            self._safe(lambda: self.writer.write("opaque", host=target[:256]))
        try:
            ur, uw, chained = await self._open(f"https://{target}", self.parent_https)
        except OSError:
            w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        if chained:
            uw.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("latin-1"))
        else:
            w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")

        async def pipe(a: asyncio.StreamReader, b: asyncio.StreamWriter) -> None:
            with contextlib.suppress(OSError):
                while data := await a.read(65536):
                    b.write(data)
                    await b.drain()
            with contextlib.suppress(OSError):
                b.write_eof()

        try:
            await asyncio.gather(pipe(r, uw), pipe(ur, w))
        finally:
            uw.close()

    async def _forward(self, head: Head, url: str, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> asyncio.StreamWriter | None:
        verb = head.first[0]
        ex: Exchange | None = None
        try:
            ex = Exchange(self, verb, url, head)
        except Exception:
            log.warning("hopscope record: exchange not recorded", exc_info=True)
        try:
            ur, uw, chained = await self._open(url, self.parent_http)
        except OSError:
            w.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            return None
        watch: asyncio.Task[bytes] | None = None
        try:
            u = urlsplit(url)
            target = url if chained else (u.path or "/") + (f"?{u.query}" if u.query else "")
            lines = [f"{verb} {target} HTTP/1.1", *(f"{k}: {v}" for k, v in head.headers if k.lower() not in _HOP),
                     "Accept-Encoding: identity", "Connection: close"]
            uw.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            if (head.get("expect") or "").lower() == "100-continue":
                w.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            body, held = b"", b""
            async for wire, data in _body(r, head, until_eof=False):
                if len(body) <= MAX_JSON:
                    body += data
                uw.write(held)
                await uw.drain()
                held = wire
            if ex is not None:  # before the last bytes leave, so an answer cannot overtake its request
                self._safe(ex.request, body)
            uw.write(held)
            await uw.drain()
            watch = asyncio.create_task(r.read(1))  # EOF: the agent hung up, so stop the upstream too
            relay = asyncio.create_task(self._relay(ex, verb, ur, w))
            done, _ = await asyncio.wait({watch, relay}, return_when=asyncio.FIRST_COMPLETED)
            if relay not in done and watch.result():
                await relay
            elif relay in done:
                relay.result()
            else:
                relay.cancel()
                with contextlib.suppress(asyncio.CancelledError, OSError):
                    await relay
        finally:
            if watch is not None:
                watch.cancel()
            if ex is not None:
                self._safe(ex.finish)
        return uw

    async def _relay(self, ex: Exchange | None, verb: str, ur: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        while True:
            head = await _read_head(ur)
            if head is None:
                w.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                return
            status = int(head.first[1])
            if status >= 200:
                break
        if ex is not None:
            self._safe(ex.response, status, head)
        lines = [" ".join(head.first), *(f"{k}: {v}" for k, v in head.headers if k.lower() not in ("connection", "keep-alive")),
                 "Connection: close"]
        w.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        if verb == "HEAD" or status in (204, 304):
            return
        async for wire, data in _body(ur, head, until_eof=True):
            w.write(wire)
            if ex is not None and data:
                self._safe(ex.feed, data)
            await w.drain()
