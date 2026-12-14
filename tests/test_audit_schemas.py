from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from hopscope.cli import main
from hopscope.schemas import NAMES, load

AUDIT = Path(__file__).parent / "fixtures/audit"


@pytest.mark.parametrize("name", NAMES)
def test_schemas_are_valid_2020_12(name: str) -> None:
    jsonschema.Draft202012Validator.check_schema(load(name))


def test_wire_fixture_lines_validate() -> None:
    v = jsonschema.Draft202012Validator(load("wire-v1"))
    lines = [json.loads(x) for f in sorted(AUDIT.rglob("*.jsonl")) for x in f.read_text().splitlines() if x]
    assert lines
    for line in lines:
        v.validate(line)


def test_wire_schema_rejects_what_the_reader_rejects() -> None:
    v = jsonschema.Draft202012Validator(load("wire-v1"))
    ok = {"schema": "hopscope.wire/v1", "hop": "h", "side": "in", "body": {}}
    assert v.is_valid(ok)
    for bad in ({**ok, "side": "both"}, {**ok, "trace_id": "0" * 32}, {**ok, "hop": ""},
                {**ok, "body": {"jsonrpc": "1.0", "method": "SendMessage"}}):
        assert not v.is_valid(bad)


@pytest.mark.parametrize(
    ("records", "extra"),
    [
        ("a2a-v1-escalating", []),
        ("a2a-v1-clean", []),
        ("oauth-scopes", ["--adapter", "map", "--config", str(AUDIT / "oauth-scopes/hopscope.toml")]),
    ],
)
def test_audit_output_validates(tmp_path: Path, records: str, extra: list[str]) -> None:
    out = tmp_path / "a.json"
    main(["audit", str(AUDIT / records), "--json", str(out), *extra])
    jsonschema.validate(json.loads(out.read_text()), load("audit-v1"))


def test_unknown_schema_name() -> None:
    with pytest.raises(ValueError, match="unknown schema"):
        load("run-v9")
