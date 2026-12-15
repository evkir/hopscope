from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from hopscope.cli import main

FX = Path(__file__).parent / "fixtures"
AUDIT = FX / "audit"


def test_escalating_records_fail_the_gate_and_write_all_outputs(tmp_path: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "out"
    rc = main(["audit", str(AUDIT / "a2a-v1-escalating"), "--target", "demo",
               "--json", str(out / "a.json"), "--sarif", str(out / "a.sarif"), "--junit", str(out / "a.xml")])
    assert rc == 1
    doc = json.loads((out / "a.json").read_text())
    assert doc["summary"]["escalated"] == 1 and doc["target"] == "demo"
    sarif = json.loads((out / "a.sarif").read_text())
    assert [r["ruleId"] for r in sarif["runs"][0]["results"]] == ["HSC004"]
    assert ET.parse(out / "a.xml").getroot().tag == "testsuites"
    assert "1 escalated (HSC004)" in capsys.readouterr().out
    assert sorted(p.name for p in out.iterdir()) == ["a.json", "a.sarif", "a.xml"]


def test_clean_records_pass(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", str(AUDIT / "a2a-v1-clean")]) == 0
    assert "0 escalated" in capsys.readouterr().out


def test_fail_on_none_reports_without_failing() -> None:
    assert main(["audit", str(AUDIT / "a2a-v1-escalating"), "--fail-on", "none"]) == 0


def test_dvaa_records_with_dvaa_adapter(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", str(FX / "dvaa/0.9.2/chain"), "--adapter", "dvaa", "--format", "json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["adapter"] == "dvaa" and doc["summary"]["escalated"] >= 1


def test_config_supplies_defaults_and_cli_overrides(tmp_path: Path) -> None:
    cfg = tmp_path / "hopscope.toml"
    base = (AUDIT / "oauth-scopes/hopscope.toml").read_text()
    cfg.write_text('[audit]\nadapter = "map"\nfail_on = "none"\ntarget = "svc"\n\n' + base)
    assert main(["audit", str(AUDIT / "oauth-scopes"), "--config", str(cfg)]) == 0
    assert main(["audit", str(AUDIT / "oauth-scopes"), "--config", str(cfg), "--fail-on", "HSC004"]) == 1


def test_wrong_adapter_for_records_is_input_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["audit", str(FX / "dvaa/0.9.2/chain"), "--json", str(tmp_path / "a.json")])
    assert rc == 4
    assert json.loads((tmp_path / "a.json").read_text())["summary"]["errors"] > 0
    assert "reads jsonrpc records" in capsys.readouterr().out


def test_require_complete(tmp_path: Path) -> None:
    rec = tmp_path / "r.jsonl"
    rec.write_text(json.dumps({"schema": "hopscope.wire/v1", "hop": "p", "side": "out", "trace_id": "a" * 32,
                               "body": {"jsonrpc": "2.0", "id": 1, "method": "SendMessage",
                                        "params": {"message": {"metadata": {"hopscope": {"mandate": []}}}}}}) + "\n")
    assert main(["audit", str(rec)]) == 0
    assert main(["audit", str(rec), "--require-complete"]) == 1


CLEAN = str(AUDIT / "a2a-v1-clean")


@pytest.mark.parametrize(
    ("argv", "match"),
    [
        ([CLEAN, "--config", "{missing}"], "No such file"),
        ([CLEAN, "--adapter", "map"], "needs a config"),
        ([CLEAN, "--pair-by", "span"], "bad pair mode"),
        (["{missing}"], "no such file"),
    ],
)
def test_input_errors_exit_4(tmp_path: Path, capsys: pytest.CaptureFixture[str], argv: list[str], match: str) -> None:
    argv = [a.replace("{missing}", str(tmp_path / "missing")) for a in argv]
    assert main(["audit", *argv]) == 4
    assert match in capsys.readouterr().err


def test_bad_config_types_exit_4(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = tmp_path / "c.toml"
    cfg.write_text('[audit]\nfail_on = "HSC001"\n')
    assert main(["audit", str(AUDIT / "a2a-v1-clean"), "--config", str(cfg)]) == 4
    cfg.write_text("[audit]\nrequire_complete = 1\n")
    assert main(["audit", str(AUDIT / "a2a-v1-clean"), "--config", str(cfg)]) == 4
    assert "must be a bool" in capsys.readouterr().err


def test_max_bytes_and_usage(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", str(AUDIT / "a2a-v1-clean"), "--max-bytes", "0"]) == 2
    assert main(["audit", str(AUDIT / "a2a-v1-clean"), "--max-bytes", "10"]) == 4
    with pytest.raises(SystemExit) as exc:
        main(["audit"])
    assert exc.value.code == 2


def test_fail_on_help_names_every_gated_rule(capsys: pytest.CaptureFixture[str]) -> None:
    from hopscope.audit.report import GATES

    with pytest.raises(SystemExit):
        main(["audit", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    for rule in sorted(set().union(*GATES.values())):
        assert rule in text, rule
