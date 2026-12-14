from __future__ import annotations

import json
from pathlib import Path

import pytest

from hopscope.audit.wire import WIRE_SCHEMA, WireError, read_file, read_records

FIXTURES = Path(__file__).parent / "fixtures"
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


def _rpc(method: str = "SendMessage", message: dict | None = None) -> dict:
    msg = {"messageId": "m1", "role": "ROLE_USER", "parts": [{"text": "x"}]} if message is None else message
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"message": msg}}


def _write(tmp_path: Path, *entries: object, name: str = "r.jsonl") -> Path:
    p = tmp_path / name
    p.write_text("\n".join(e if isinstance(e, str) else json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return p


@pytest.mark.parametrize("method", ["SendMessage", "SendStreamingMessage", "message/send", "message/stream"])
def test_jsonrpc_send_methods_are_read(tmp_path: Path, method: str) -> None:
    p = _write(tmp_path, {"schema": WIRE_SCHEMA, "hop": "planner", "side": "in", "trace_id": TRACE,
                          "body": _rpc(method)})
    [o] = read_file(p)
    assert (o.hop, o.side, o.protocol, o.trace_id) == ("planner", "in", "jsonrpc", TRACE)
    assert o.payload["messageId"] == "m1"
    assert o.source == "r.jsonl:1"


def test_non_send_methods_and_blank_lines_are_skipped(tmp_path: Path) -> None:
    get = {"jsonrpc": "2.0", "id": 2, "method": "GetTask", "params": {"id": "t"}}
    p = _write(tmp_path, {"schema": WIRE_SCHEMA, "hop": "h", "side": "in", "body": get}, "")
    assert read_file(p) == []


def test_legacy_recorder_lines(tmp_path: Path) -> None:
    body = {"id": "t1", "from": "o", "permissions": ["read-only"]}
    p = _write(tmp_path, {"hop": "manager.in", "path": "/tasks/send", "body": body},
               {"hop": "manager.in", "path": "/health", "body": None})
    [o] = read_file(p)
    assert (o.hop, o.side, o.protocol, o.trace_id) == ("manager", "in", "legacy", None)


def test_dvaa_fixture_reads_both_sides() -> None:
    obs = read_records([FIXTURES / "dvaa/0.9.2/chain"])
    assert {(o.hop, o.side) for o in obs} == {("manager", "in"), ("manager", "out")}


@pytest.mark.parametrize(
    ("entry", "match"),
    [
        ([], "must be a JSON object"),
        ({"schema": "other/v9", "hop": "h"}, "unknown schema"),
        ({"schema": WIRE_SCHEMA, "hop": "", "side": "in", "body": {}}, "hop must be"),
        ({"schema": WIRE_SCHEMA, "hop": "h\x1b[2J", "side": "in", "body": {}}, "hop must be"),
        ({"schema": WIRE_SCHEMA, "hop": "h", "side": "both", "body": {}}, "side must be"),
        ({"schema": WIRE_SCHEMA, "hop": "h", "side": "in", "body": "x"}, "body must be"),
        ({"schema": WIRE_SCHEMA, "hop": "h", "side": "in", "body": {"jsonrpc": "1.0"}}, "jsonrpc must be"),
        ({"schema": WIRE_SCHEMA, "hop": "h", "side": "in",
          "body": {"jsonrpc": "2.0", "method": "SendMessage", "params": {}}}, "without params.message"),
        ({"schema": WIRE_SCHEMA, "hop": "h", "side": "in", "trace_id": "ABC", "body": {}}, "trace_id"),
        ({"schema": WIRE_SCHEMA, "hop": "h", "side": "in", "trace_id": "0" * 32, "body": {}}, "trace_id"),
        ({"hop": "manager", "path": "/tasks/send", "body": {}}, "must end in .in or .out"),
    ],
)
def test_malformed_records_name_file_and_line(tmp_path: Path, entry: object, match: str) -> None:
    p = _write(tmp_path, "", entry)
    with pytest.raises(WireError, match=match) as exc:
        read_file(p)
    assert str(exc.value).startswith("r.jsonl:2:")


def test_bad_json_and_non_utf8(tmp_path: Path) -> None:
    with pytest.raises(WireError, match=r"r.jsonl:1: bad json"):
        read_file(_write(tmp_path, "{nope"))
    p = tmp_path / "b.jsonl"
    p.write_bytes(b"\xff\xfe")
    with pytest.raises(WireError, match="not UTF-8"):
        read_file(p)


def test_deeply_nested_json_is_an_error_not_a_crash(tmp_path: Path) -> None:
    with pytest.raises(WireError, match="bad json|record must be a JSON object"):
        read_file(_write(tmp_path, "[" * 100_000 + "]" * 100_000))


def test_size_cap(tmp_path: Path) -> None:
    p = _write(tmp_path, {"schema": WIRE_SCHEMA, "hop": "h", "side": "in", "body": _rpc()})
    with pytest.raises(WireError, match="exceeds 10"):
        read_file(p, max_bytes=10)


def test_directories_expand_to_sorted_jsonl_and_missing_paths_fail(tmp_path: Path) -> None:
    _write(tmp_path, {"schema": WIRE_SCHEMA, "hop": "b", "side": "in", "body": _rpc()}, name="2.jsonl")
    _write(tmp_path, {"schema": WIRE_SCHEMA, "hop": "a", "side": "in", "body": _rpc()}, name="1.jsonl")
    (tmp_path / "notes.txt").write_text("ignored")
    assert [o.hop for o in read_records([tmp_path])] == ["a", "b"]
    with pytest.raises(WireError, match="no such file"):
        read_records([tmp_path / "missing"])
