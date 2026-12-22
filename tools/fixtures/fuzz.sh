#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
work=${SW_RUSTC_DIR:-/tmp/sw-rustc}-fuzz
rm -rf "$work/state"
if ! SW_FUZZ_BUILD="$work/build" SW_FUZZ_DIR="$work/state" python3 -I "$here/tools/fuzz/run.py" --seconds 1 --seed 1 > "$work.log" 2>&1; then
  grep -E "^(found|error|fuzz)" -A6 "$work.log" | head -n 60
  exit 1
fi
tail -n 1 "$work.log"
