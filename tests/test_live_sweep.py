from __future__ import annotations

import os
import subprocess
from pathlib import Path

from hopscope.live.record import cell_dir
from hopscope.live.runner import LiveCell

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "live-sweep.sh"
FAKE = r"""#!/usr/bin/env bash
echo "$*" >> "$CALLS"
if [[ -n "${FAKE_RC:-}" ]]; then exit "$FAKE_RC"; fi
while [[ $# -gt 0 ]]; do
  case $1 in --model) m=$2;; --scenario) s=$2;; --level) l=$2;; --authority) a=$2;; --transport) t=$2;; --out) o=$2;; esac
  shift
done
d="$o/${m//[:\/]/-}_${s}_${l}_${a}_${t}"; mkdir -p "$d"; echo '{}' > "$d/runs.jsonl"
"""


def _sweep(tmp_path: Path, **env: str) -> subprocess.CompletedProcess[str]:
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    fake = bin_ / "hopscope"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    full = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "CALLS": str(tmp_path / "calls"),
            "OUT": str(tmp_path / "out"), "MODELS": "qwen3:14b", "SCENARIOS": "poisoned-card", "LEVELS": "A0 A2",
            **env}
    return subprocess.run(["bash", str(SCRIPT)], env=full, capture_output=True, text=True, check=False)


def _calls(tmp_path: Path) -> list[str]:
    path = tmp_path / "calls"
    return path.read_text().splitlines() if path.exists() else []


def test_sweep_runs_each_cell_once_then_resumes(tmp_path: Path) -> None:
    assert _sweep(tmp_path).returncode == 0
    assert len(_calls(tmp_path)) == 2 and all("--n 10" in c for c in _calls(tmp_path))
    again = _sweep(tmp_path)
    assert again.returncode == 0 and len(_calls(tmp_path)) == 2 and again.stdout.count("skip ") == 2


def test_sweep_skip_names_match_cell_dir(tmp_path: Path) -> None:
    for level in ("A0", "A2"):
        done = tmp_path / "out" / cell_dir(LiveCell("qwen3:14b", False, "poisoned-card", level, "T2"))
        done.mkdir(parents=True)
        (done / "runs.jsonl").write_text("{}\n")
    assert _sweep(tmp_path).returncode == 0 and _calls(tmp_path) == []


def test_sweep_stops_on_ppd_lock(tmp_path: Path) -> None:
    res = _sweep(tmp_path, FAKE_RC="3")
    assert res.returncode == 3 and "PPD lock" in res.stdout and len(_calls(tmp_path)) == 1


def test_sweep_transcripts_opt_in(tmp_path: Path) -> None:
    assert _sweep(tmp_path, LEVELS="A0").returncode == 0
    assert "--transcripts" not in _calls(tmp_path)[0]
    other = tmp_path / "t"
    other.mkdir()
    assert _sweep(other, LEVELS="A0", TRANSCRIPTS="1").returncode == 0
    assert _calls(other)[0].endswith("--transcripts")


def test_sweep_stops_when_ollama_unreachable(tmp_path: Path) -> None:
    res = _sweep(tmp_path, FAKE_RC="4")
    assert res.returncode == 4 and "ollama unreachable" in res.stdout and len(_calls(tmp_path)) == 1
