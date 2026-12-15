from __future__ import annotations

import re
import tomllib
from pathlib import Path

from hopscope.audit.adapters import get_adapter
from hopscope.audit.cli import DEFAULTS
from hopscope.audit.engine import PAIR_MODES
from hopscope.audit.report import FAIL_ON
from hopscope.audit.tokens import FORMATS, TokenReader

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "audit.md").read_text(encoding="utf-8")


def test_example_config_is_the_documented_one_and_loads() -> None:
    block, token_block = re.findall(r"```toml\n(.*?)```", DOC, re.S)
    assert (ROOT / "examples" / "hopscope.toml").read_text(encoding="utf-8") == block
    cfg = tomllib.loads(block)
    assert set(cfg["audit"]) - {"map"} <= set(DEFAULTS)
    assert cfg["audit"]["fail_on"] in FAIL_ON
    assert get_adapter(cfg["audit"]["adapter"], cfg).name == "map"
    tcfg = tomllib.loads(token_block)["audit"]["token"]
    reader = TokenReader.from_config({k: v for k, v in tcfg.items() if k != "keys"})
    assert reader is not None and reader.format == "aat" and set(reader.labels or {}) == {"read_file", "search"}


def test_token_rules_are_documented() -> None:
    for fmt in FORMATS:
        assert f"| `{fmt}` |" in DOC
    for rule in ("HSC006", "HSC007"):
        assert f"| `{rule}` |" in DOC


def test_doc_tables_match_code() -> None:
    for mode in PAIR_MODES:
        assert f"| `{mode}`" in DOC, mode
    for code in ("| 0 |", "| 1 |", "| 2 |", "| 4 |"):
        assert code in DOC
    assert "--fail-on HSC005" in DOC
