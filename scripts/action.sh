#!/usr/bin/env bash
# Runs frostpy for the composite action. Inputs arrive as environment
# variables, never spliced into this file, so a crafted input cannot become
# shell code.
set -uo pipefail

read -r -a paths <<< "${FROSTPY_PATHS:-.}"
read -r -a extra <<< "${FROSTPY_ARGS:-}"
format="${FROSTPY_FORMAT:-github}"

frostpy "${paths[@]}" --format "$format" "${extra[@]}"
status=$?

if [ "$status" -eq 2 ]; then
  echo "frostpy: exited with an error" >&2
  exit 2
fi
if [ "$status" -eq 1 ] && [ "${FROSTPY_FAIL_ON_FINDINGS:-true}" != "true" ]; then
  echo "frostpy: findings reported, not failing the job (fail-on-findings=false)"
  exit 0
fi
exit "$status"
