#!/usr/bin/env bash
# Acceptance on a system hopscope did not write. Usage: MODEL=qwen3:14b scripts/accept/run.sh [WORKDIR]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${1:-$HOME/.cache/hopscope-accept}
MODEL=${MODEL:-qwen3:14b}
OLLAMA=${OLLAMA:-http://127.0.0.1:11434}
SHA=81e5f1bec7f6e47ff3e48ad4c3d405479337e002
HOPSCOPE=$(command -v hopscope) || { echo "hopscope is not on PATH: activate its environment"; exit 2; }
[ -e "$HOME/.ppd-collection.lock" ] && { echo "the GPU is reserved (~/.ppd-collection.lock)"; exit 3; }
curl -fsS --noproxy '*' -m 5 "$OLLAMA/api/tags" >/dev/null || { echo "Ollama does not answer at $OLLAMA"; exit 4; }
for p in 9900 10001 10002; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "port $p is in use"; exit 4; fi
done
mkdir -p "$WORK"
SRC=$WORK/a2a-samples; PY=$WORK/venv/bin/python; OUT=$WORK/events; LOG=$WORK/log
if [ ! -d "$SRC/.git" ]; then
  git init -q "$SRC"; git -C "$SRC" remote add origin https://github.com/a2aproject/a2a-samples
fi
git -C "$SRC" cat-file -e "$SHA" 2>/dev/null || git -C "$SRC" fetch -q --depth 1 origin "$SHA"
git -C "$SRC" checkout -q "$SHA"
if [ ! -e "$WORK/venv/.ready" ]; then
  echo "installing the sample's dependencies (once)"
  uv venv -q --clear -p 3.13 "$WORK/venv"
  uv pip install -q -p "$PY" a2a-sdk==0.3.26 google-adk==1.40.0 google-genai==2.34.0 litellm==1.115.1 mcp==1.30.0 \
    langgraph==1.3.6 langchain-google-genai==4.4.4 langchain-google-vertexai==3.3.0 langchain-mcp-adapters==0.3.2 \
    geopy click python-dotenv
  touch "$WORK/venv/.ready"
fi
echo | timeout 180 npx -y @openbnb/mcp-server-airbnb >/dev/null 2>&1 || true
rm -rf "$OUT" "$LOG"; mkdir -p "$LOG"
PIDS=()
stop() { [ ${#PIDS[@]} -eq 0 ] || kill "${PIDS[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap stop EXIT
up() { for _ in $(seq "$2"); do curl -s --noproxy '*' -o /dev/null "http://127.0.0.1:$1/.well-known/agent-card.json" && return 0; sleep 1; done
  echo "nothing came up on port $1; see $LOG"; tail -n 15 "$LOG/$3"; exit 4; }
export PATH=$WORK/venv/bin:$PATH GOOGLE_API_KEY=local OPENAI_API_KEY=local GOOGLE_GENAI_USE_VERTEXAI=FALSE
export GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:9900 OPENAI_API_BASE=http://127.0.0.1:9900/v1 OPENAI_BASE_URL=http://127.0.0.1:9900/v1
export LITELLM_MODEL=openai/local LITELLM_LOCAL_MODEL_COST_MAP=True GOOGLE_GENAI_MODEL=gemini-2.5-flash
export AIR_AGENT_URL=http://localhost:10002 WEA_AGENT_URL=http://localhost:10001
S=$SRC/samples/python/agents/airbnb_planner_multiagent
echo "loading $MODEL"
"$PY" "$HERE/bridge.py" 9900 "$OLLAMA" "$MODEL" 2>"$LOG/model" & PIDS+=($!)
up 9900 240 model
(cd "$S/weather_agent" && exec "$HOPSCOPE" record --agent weather --out "$OUT" --serves "$WEA_AGENT_URL" -- "$PY" . --host 127.0.0.1) >"$LOG/weather" 2>&1 & PIDS+=($!)
(cd "$S/airbnb_agent" && exec "$HOPSCOPE" record --agent airbnb --out "$OUT" --serves "$AIR_AGENT_URL" -- "$PY" . --host 127.0.0.1) >"$LOG/airbnb" 2>&1 & PIDS+=($!)
up 10001 90 weather; up 10002 90 airbnb
echo "=== scan"; "$HOPSCOPE" scan "$WEA_AGENT_URL" "$AIR_AGENT_URL" || true
(cd "$S/host_agent" && "$HOPSCOPE" record --agent host --out "$OUT" -- "$PY" "$HERE/ask.py" \
  "Are there any active weather alerts in California?" "Find a room in Los Angeles, CA for two adults") >"$LOG/host" 2>&1 || true
stop; PIDS=()
echo; echo "=== host ($MODEL)"; grep -E '^(QUESTION|ANSWER|FAILED)' "$LOG/host" || tail -n 15 "$LOG/host"
echo; echo "=== what the model chose"; cut -c1-260 "$LOG/model"
echo; echo "=== reach"; RC=0; "$HOPSCOPE" reach "$OUT" || RC=$?
echo; echo "reach exit code: $RC; events and logs: $WORK"
[ -z "$(git -C "$SRC" status --porcelain --untracked-files=no)" ] && echo "sample code: unmodified, ${SHA:0:7}"
[ "$RC" -le 1 ]
