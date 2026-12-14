from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from hopscope.audit.record import MAX_BODY, RecordIngress, WireRecorder, egress_hook, trace_id_of
from hopscope.audit.wire import read_file

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
TP = f"00-{TRACE}-00f067aa0ba902b7-01"
SEND = {"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {"message": {"messageId": "m"}}}


@pytest.mark.parametrize(
    ("header", "want"),
    [
        (TP, TRACE),
        (TP.upper(), TRACE),
        (f"  {TP} ", TRACE),
        (None, None),
        ("", None),
        ("00-" + "0" * 32 + "-00f067aa0ba902b7-01", None),
        ("garbage", None),
        ("00-short-00f067aa0ba902b7-01", None),
    ],
)
def test_traceparent(header: str | None, want: str | None) -> None:
    assert trace_id_of(header) == want


async def _echo(scope: dict[str, Any], receive: Any, send: Any) -> None:
    body = b""
    while True:
        msg = await receive()
        body += msg.get("body", b"")
        if not msg.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})


def _post(app: Any, content: bytes, headers: dict[str, str] | None = None, method: str = "POST") -> httpx.Response:
    async def go() -> httpx.Response:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://hop") as c:
            return await c.request(method, "/", content=content, headers=headers)

    return asyncio.run(go())


def test_ingress_records_send_and_passes_body_unchanged(tmp_path: Path) -> None:
    app = RecordIngress(_echo, WireRecorder(tmp_path, "planner.in"), "planner")
    raw = json.dumps(SEND).encode()
    resp = _post(app, raw, {"traceparent": TP})
    assert resp.content == raw
    [o] = read_file(tmp_path / "planner.in.jsonl")
    assert (o.hop, o.side, o.trace_id, o.payload) == ("planner", "in", TRACE, SEND["params"]["message"])


@pytest.mark.parametrize(
    ("content", "method"),
    [
        (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {}}).encode(), "POST"),
        (b"not json", "POST"),
        (b"[1, 2]", "POST"),
        (b"", "GET"),
    ],
)
def test_ingress_ignores_what_is_not_a_send_and_never_breaks(tmp_path: Path, content: bytes, method: str) -> None:
    app = RecordIngress(_echo, WireRecorder(tmp_path, "h.in"), "h")
    assert _post(app, content, method=method).status_code == 200
    assert not (tmp_path / "h.in.jsonl").exists()


def test_oversized_bodies_pass_through_unrecorded(tmp_path: Path) -> None:
    big = dict(SEND, params={"message": {"messageId": "m", "pad": "x" * (MAX_BODY + 1)}})
    raw = json.dumps(big).encode()
    resp = _post(RecordIngress(_echo, WireRecorder(tmp_path, "h.in"), "h"), raw)
    assert resp.content == raw
    assert not (tmp_path / "h.in.jsonl").exists()


def test_egress_hook_records_outgoing_send(tmp_path: Path) -> None:
    async def go() -> None:
        hook = egress_hook(WireRecorder(tmp_path, "planner.out"), "planner")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_echo), base_url="http://w",
                                     event_hooks={"request": [hook]}) as c:
            await c.post("/", json=SEND, headers={"traceparent": TP})

    asyncio.run(go())
    [o] = read_file(tmp_path / "planner.out.jsonl")
    assert (o.hop, o.side, o.trace_id) == ("planner", "out", TRACE)


def test_write_failures_are_logged_not_raised(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    rec = WireRecorder(tmp_path, "h.in")
    rec.path.mkdir()
    rec.record("h", "in", json.dumps(SEND).encode(), None)
    assert "could not record" in caplog.text


@pytest.mark.parametrize("name", ["", "../x", "a/b", "x" * 129])
def test_recorder_file_names_are_confined(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="recorder file name"):
        WireRecorder(tmp_path, name)
