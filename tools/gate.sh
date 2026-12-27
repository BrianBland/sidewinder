#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
crates=("$@")
if git ls-files | grep -E "(__pycache__|\.pyc$|Cargo\.(toml|lock)$)" >&2; then echo "gate: generated files tracked" >&2; exit 1; fi
if git ls-files -- fixtures/large | grep . >&2; then echo "gate: fixtures/large is local data and must never be tracked" >&2; exit 1; fi
if git grep --cached -nE "std::collections::(\{[^}]*)?Hash(Map|Set)" -- "*.rs" "*.rt" ":!crates/keyed" >&2; then echo "gate: use keyed::HashMap and keyed::HashSet" >&2; exit 1; fi
if git grep --cached -nI -e "/home/[a-z]" -- . ":!tools/gate.sh" >&2; then echo "gate: absolute home paths in tracked files" >&2; exit 1; fi
python3 -I tools/clauses.py never_panics
if [ -x toolchain/rattle/rattle/build/rattle ]; then
  green="${SW_RATTLE_CRATES:-$(cat tools/rattle_green.txt)}"
  if [ -n "$green" ]; then
    rt=()
    for c in $green; do rt+=("//crates/$c/..."); done
    bazel build "${rt[@]}"
    bazel test "${rt[@]}" --test_tag_filters=-slow
  fi
  bazel build //tools/node:node_driver //tools/replay:replay_driver
  mode=rattle
else
  echo "gate: no rattle binary, stand-in mode" >&2
  mode=stand-in
fi
for t in tools/clauses_test.py tools/node/launch_test.py tools/node/preflight_test.py tools/node/status_test.py tools/release/pack_test.py; do
  python3 -I "$t"
done
python3 -I tools/rustc_check.py "${crates[@]}"
if [ ${#crates[@]} -eq 0 ]; then python3 -I tools/panic_sites.py; fi
for t in tools/fixtures/*.sh; do
  [ -e "$t" ] && "$t"
done
echo "gate: ok ($mode)"
