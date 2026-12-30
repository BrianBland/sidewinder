#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
fixtures=${EEST_FIXTURES:-}
if [ -z "$fixtures" ] || [ ! -d "$fixtures" ]; then
  echo "eest: SKIPPED, no fixtures at '$fixtures' (set EEST_FIXTURES to the state_tests directory of an execution-spec-tests release)"
  exit 0
fi
work=${SW_EEST_DIR:-${SW_RUSTC_DIR:-/tmp/sw-eest}-eest}
jobs=$(( ($(nproc) + 3) / 4 ))
mkdir -p "$work"
rm -f "$work"/*.log
suite() {
  local build=$1 cpu=$2 tier
  for tier in 0 1; do
    RUSTFLAGS="-C target-cpu=$cpu -A warnings" python3 -I "$here/tools/eest/run.py" --fixtures "$fixtures" \
      --work "$work/$build" --out "$work/$build/out-$tier" --jobs "$jobs" --jit "$tier" > "$work/$build-$tier.log" 2>&1 || return 1
  done
}
suites=()
suite portable x86-64 & suites+=($!)
suite native native & suites+=($!)
failed=0
for each in "${suites[@]}"; do wait "$each" || failed=1; done
if grep -qw avx512vl /proc/cpuinfo && grep -qw avx512vbmi /proc/cpuinfo && grep -qw avx512_vbmi2 /proc/cpuinfo; then
  echo "eest: the portable build has the plain loop of the interpreter, the native build the threaded one"
else
  echo "eest: this processor lacks AVX-512 VL, VBMI or VBMI2, so both builds have the plain loop only"
fi
for build in portable native; do
  for tier in 0 1; do
    log="$work/$build-$tier.log"
    echo "eest: $build build, jit $tier"
    if [ ! -e "$log" ]; then
      echo "eest: not run, an earlier step of the $build build failed"
    elif grep -q "^total" "$log"; then
      grep -E "^(files|fork|total|failures|eest)" "$log"
    else
      tail -n 20 "$log"
    fi
  done
done
if [ "$failed" != 0 ]; then
  echo "eest: FAILED" >&2
  exit 1
fi
