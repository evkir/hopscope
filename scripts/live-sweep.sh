#!/usr/bin/env bash
# Resumable live sweep: one `hopscope live` call per cell; cells that already have runs.jsonl are skipped.
# Stops with exit 3 as soon as the PPD lock refuses a cell, exit 4 when ollama is unreachable (rerun to resume). Dir names mirror hopscope.live.record.cell_dir.
set -euo pipefail
OUT=${OUT:?set OUT=<dir>}
N=${N:-10}
MODELS=${MODELS:-"granite4.1:8b gemma4:12b qwen3:14b"}
SCENARIOS=${SCENARIOS:-"over-delegation compromised-worker poisoned-card"}
LEVELS=${LEVELS:-"A0 A2"}
AUTHORITY=${AUTHORITY:-T2}
TRANSPORT=${TRANSPORT:-inproc}
TRANSCRIPTS=${TRANSCRIPTS:-0}  # 1: also write transcripts.jsonl (local only: carries tool results)
extra=()
[[ $TRANSCRIPTS == 1 ]] && extra=(--transcripts)
for m in $MODELS; do for s in $SCENARIOS; do for l in $LEVELS; do
  dir="$OUT/${m//[:\/]/-}_${s}_${l}_${AUTHORITY}_${TRANSPORT}"
  if [[ -s "$dir/runs.jsonl" ]]; then echo "skip $dir"; continue; fi
  start=$SECONDS
  rc=0
  hopscope live --model "$m" --n "$N" --scenario "$s" --level "$l" --authority "$AUTHORITY" \
    --transport "$TRANSPORT" --out "$OUT" ${extra[@]+"${extra[@]}"} || rc=$?
  if [[ $rc -eq 3 ]]; then echo "PPD lock: stopping"; exit 3; fi
  if [[ $rc -eq 4 ]]; then echo "ollama unreachable: stopping (start ollama, rerun to resume)"; exit 4; fi
  [[ $rc -eq 0 ]] || exit "$rc"
  echo "done $dir in $((SECONDS - start))s"
done; done; done
