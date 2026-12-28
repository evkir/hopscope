#!/usr/bin/env bash
# Run `hopscope prove` on public projects. Usage: scripts/survey/run.sh LIST [OUT]
# LIST: lines "OWNER/REPO COMMIT". Their code runs only in a container: no network, no keys, nothing mounted.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LIST=$1
OUT=${2:-$HOME/.cache/hopscope-survey}
IMAGE=hopscope-survey
for c in docker gh timeout; do command -v "$c" >/dev/null || { echo "$c is not installed"; exit 2; }; done
mkdir -p "$OUT"
rm -f "$OUT"/*.json "$OUT"/*.log
echo "building the image"
docker build -q -t "$IMAGE" -f "$ROOT/scripts/survey/Dockerfile" "$ROOT" >/dev/null
TMP=$(mktemp -d)
NAME=hopscope-survey-$$
trap 'rm -rf "$TMP"; docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
while read -r REPO SHA _ <&3; do
  [[ $REPO =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ && $SHA =~ ^[0-9a-f]{40,64}$ ]] || { [ -z "$REPO" ] || echo "skipped: $REPO"; continue; }
  KEY=${REPO/\//__}
  echo "$REPO"
  if ! timeout 180 gh api "repos/$REPO/tarball/$SHA" >"$TMP/a.tgz" 2>"$OUT/$KEY.log"; then echo "  not downloaded"; continue; fi
  timeout 1800 docker run -i --rm --name "$NAME" --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --memory 3g --pids-limit 256 --tmpfs /work:rw,nosuid,nodev,size=1g,mode=1777 --tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777 \
    -e HOME=/tmp -e OPENAI_API_KEY=none -e GOOGLE_API_KEY=none --entrypoint sh "$IMAGE" -c \
    'mkdir /work/p && tar -xzf - --no-same-owner --strip-components=1 -C /work/p && cd /work/p && exec hopscope prove . --stand-ins --isolated --json --fail-on none' \
    <"$TMP/a.tgz" >"$OUT/$KEY.json" 2>"$OUT/$KEY.log" || true
  docker rm -f "$NAME" >/dev/null 2>&1 || true
done 3<"$LIST"
python3 -I "$ROOT/scripts/survey/summary.py" "$OUT"
