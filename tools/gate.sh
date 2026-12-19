#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
crates=("$@")
if git ls-files | grep -E "(__pycache__|\.pyc$|Cargo\.(toml|lock)$)" >&2; then echo "gate: generated files tracked" >&2; exit 1; fi
if git grep --cached -nI -e "/home/[a-z]" -- . ":!tools/gate.sh" >&2; then echo "gate: absolute home paths in tracked files" >&2; exit 1; fi
if [ -x toolchain/rattle/rattle/build/rattle ]; then
  targets="$(bazel query 'kind("rattle_.*", //crates/...)' 2>/dev/null || true)"
  if [ -n "$targets" ]; then
    bazel build //crates/...
    bazel test //crates/... --test_tag_filters=-slow
  fi
  mode=rattle
else
  echo "gate: no rattle binary, stand-in mode" >&2
  mode=stand-in
fi
python3 -I tools/rustc_check.py "${crates[@]}"
for t in tools/fixtures/*.sh; do
  [ -e "$t" ] && "$t"
done
echo "gate: ok ($mode)"
