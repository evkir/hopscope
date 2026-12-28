#!/usr/bin/env bash
# Body of action.yml: finds how the project declares its dependencies, runs prove beside them, reports to GitHub.
set -euo pipefail

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/hopscope.XXXXXX")
report="$work/prove.json"
hopscope=(python -c 'import sys; from hopscope.cli import main; sys.exit(main(sys.argv[1:]))')

args=(prove "$HS_PATH" --fail-on "$HS_FAIL_ON" --report "$report" --sarif "$HS_SARIF")
[ -n "$HS_BASELINE" ] && args+=(--baseline "$HS_BASELINE")
[ "$HS_STRICT" = "true" ] && args+=(--strict)
[ "$HS_STAND_INS" = "true" ] && args+=(--stand-ins)
rm -f "$HS_SARIF"

python3 -m venv "$work/uv"
"$work/uv/bin/python" -m pip install --quiet --disable-pip-version-check uv
uv="$work/uv/bin/uv"

# The nearest folder above the agents that says what it depends on.
dir=${HS_PATH%%:*}
[ -d "$dir" ] || dir=$(dirname "$dir")
dir=$(cd "$dir" 2>/dev/null && pwd || pwd)
top=$(pwd)
kind=none
while :; do
  if [ -f "$dir/pyproject.toml" ] && grep -q '^\[project\]' "$dir/pyproject.toml"; then kind=project; break; fi
  if [ -f "$dir/requirements.txt" ]; then kind=requirements; break; fi
  if [ "$dir" = "$top" ] || [ "$dir" = / ]; then break; fi
  dir=$(dirname "$dir")
done

read -r -a extra <<< "$HS_UV_ARGS"
rc=0
if [ -n "$HS_PYTHON" ]; then
  echo "environment: $HS_PYTHON"
  "$uv" pip install --quiet --python "$HS_PYTHON" "$ACTION_PATH" && ran=1 || ran=0
  hopscope[0]=$HS_PYTHON
  if [ "$ran" = 1 ]; then "${hopscope[@]}" "${args[@]}" || rc=$?; else rc=4; fi
else
  unset VIRTUAL_ENV
  case $kind in
    project) from=(--project "$dir"); echo "environment: $dir/pyproject.toml" ;;
    requirements) from=(--no-project --with-requirements "$dir/requirements.txt"); echo "environment: $dir/requirements.txt" ;;
    none) from=(--no-project); echo "environment: no pyproject.toml with [project] and no requirements.txt found" ;;
  esac
  "$uv" run --quiet "${from[@]}" ${extra[@]+"${extra[@]}"} --with "$ACTION_PATH" "${hopscope[@]}" "${args[@]}" || rc=$?
fi

"$work/uv/bin/python" "$ACTION_PATH/scripts/action/github.py" "$report" "$rc" "$HS_FAIL_ON"
