#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
fixtures=${EEST_FIXTURES:-$HOME/work/eest-fixtures/v5.4.0-develop/fixtures/state_tests}
if [ ! -d "$fixtures" ]; then
  echo "eest: SKIPPED, no fixtures at $fixtures (set EEST_FIXTURES to the state_tests directory of an execution-spec-tests release)"
  exit 0
fi
work=${SW_EEST_DIR:-${SW_RUSTC_DIR:-/tmp/sw-eest}-eest}
for tier in 0 1; do
  echo "eest: jit $tier"
  python3 "$here/tools/eest/run.py" --fixtures "$fixtures" --work "$work" --out "$work/out" --jit "$tier" 2>&1 | grep -E "^(files|fork|total|failures|eest)"
done
