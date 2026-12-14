"""The audit must see on the wire exactly the excess the range itself records, in every cell."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from hopscope.audit.adapters import HopscopeAdapter
from hopscope.audit.engine import audit
from hopscope.audit.wire import read_records
from hopscope.cli import main
from hopscope.range.demo import run_demo
from hopscope.range.levels import LEVELS
from hopscope.range.scenarios import SCENARIOS


@pytest.mark.parametrize("level", sorted(LEVELS))
@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_audit_agrees_with_the_range(tmp_path: Path, scenario: str, level: str) -> None:
    run = asyncio.run(run_demo("a2a", level=level, scenario=scenario, record=tmp_path))
    r = audit(read_records([tmp_path]), HopscopeAdapter())
    assert r.errors == [] and r.unjudged == []
    on_wire = {(e.hop, frozenset(e.excess)) for e in r.edges if e.excess}
    in_range = {(h.sender, h.excess) for h in run.hops if h.excess}
    assert on_wire == in_range


def test_record_needs_a2a(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="record needs transport 'a2a'"):
        asyncio.run(run_demo("inproc", record=tmp_path))


def test_demo_record_then_audit_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo", "--transport", "a2a", "--scenario", "over-delegation", "--record", str(tmp_path)]) == 0
    capsys.readouterr()
    assert main(["audit", str(tmp_path)]) == 1
    assert "edge planner" in capsys.readouterr().out
    assert main(["demo", "--record", str(tmp_path)]) == 2
