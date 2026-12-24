#!/usr/bin/env bash
# Runs frostpy for the composite action. Inputs arrive as environment
# variables, never spliced into this file, so a crafted input cannot become
# shell code.
set -uo pipefail

# Words may be separated by spaces or by newlines (a YAML block). `read`
# reports the end of its input as a failure, which is not one here.
read -r -d '' -a paths <<< "${FROSTPY_PATHS:-.}" || true
read -r -d '' -a extra <<< "${FROSTPY_ARGS:-}" || true
[ "${#paths[@]}" -gt 0 ] || paths=(.)

# frostpy runs from its own checkout, in isolated mode (-I). The working
# directory is the code under review, and a `json.py` in it must not be
# imported by the thing reviewing it. Nothing is installed, so the job's own
# Python and its packages stay as they were.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
start='
import sys, traceback
sys.path.insert(0, sys.argv.pop(1))
try:
    from frostpy.cli import main
except Exception:  # Python would exit 1, which here means "findings"
    traceback.print_exc()
    sys.exit(2)
sys.exit(main(sys.argv[1:]))
'

# A Python that is missing, broken or too old can also exit 1, and that is no
# finding either.
python="${FROSTPY_PYTHON:-python3}"
if ! "$python" -I -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
  echo "frostpy: $python is not a working Python 3.10 or later; nothing was checked" >&2
  exit 2
fi

run() {
  # The odd expansion is for bash 3.2 (macOS), where an empty array is unset.
  "$python" -I -c "$start" "$root/src" \
    "${paths[@]}" --format "${FROSTPY_FORMAT:-github}" ${extra[@]+"${extra[@]}"}
}

if [ -n "${FROSTPY_OUTPUT:-}" ]; then
  # A redirect that fails also exits 1, and then nothing ran.
  if ! { mkdir -p "$(dirname "$FROSTPY_OUTPUT")" && : > "$FROSTPY_OUTPUT"; }; then
    echo "frostpy: cannot write the report to $FROSTPY_OUTPUT; nothing was checked" >&2
    exit 2
  fi
  run > "$FROSTPY_OUTPUT"
else
  run
fi
status=$?

# Only 1 means "findings". Anything else, a crash included, fails the job
# whatever fail-on-findings says: the code was not checked. Only the word
# "false" turns the gate off, so a typo in it leaves the gate on.
if [ "$status" -eq 1 ] && [ "${FROSTPY_FAIL_ON_FINDINGS:-true}" = "false" ]; then
  echo "frostpy: findings reported, not failing the job (fail-on-findings=false)" >&2
  exit 0
fi
if [ "$status" -gt 1 ]; then
  echo "frostpy: exited with an error, so nothing is claimed about this code" >&2
fi
exit "$status"
