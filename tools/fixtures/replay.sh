#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
export SW_REPLAY_DIR=${SW_REPLAY_DIR:-${SW_RUSTC_DIR:-/tmp/sw-replay}-replay} PYTHONPATH="$here/tools/replay"
mkdir -p "$SW_REPLAY_DIR"
python3 -c 'import replay; replay.build_driver()'
if [ ! -d "$here/fixtures/large/prestate" ]; then
  echo "replay: the driver builds; SKIPPED the blocks, no fixtures/large"
  exit 0
fi
log="$SW_REPLAY_DIR/gate.log"
SW_REPLAY_JIT=1 SW_REPLAY_SERVED=1 python3 "$here/tools/replay/replay.py" --from 71988786 --to 71988985 --offline --jobs 4 --parallel 4 > "$log" 2>&1 || { tail -n 20 "$log"; exit 1; }
echo "replay: $(grep '^matched' "$log")"
