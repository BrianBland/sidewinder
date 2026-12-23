#!/usr/bin/env bash
set -euo pipefail
python3 -I tools/keccak/wide.py --check > /dev/null
