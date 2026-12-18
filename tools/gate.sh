#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[ -x toolchain/rattle/rattle/build/rattle ] || { echo "run toolchain/setup.sh first" >&2; exit 1; }
targets="$(bazel query 'kind("rattle_.*", //crates/...)' 2>/dev/null || true)"
if [ -n "$targets" ]; then
  bazel build //crates/...
  bazel test //crates/... --test_tag_filters=-slow
fi
for t in tools/fixtures/*.sh; do
  [ -e "$t" ] && "$t"
done
echo "gate: ok"
