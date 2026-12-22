#!/usr/bin/env bash
set -euo pipefail
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
python3 -I tools/ifma/gen.py --check 400 --rust "$out" > /dev/null
cmp -s "$out" crates/secp256k1/src/ifma_kernels.rs || { echo "ifma: crates/secp256k1/src/ifma_kernels.rs differs from tools/ifma/gen.py output" >&2; exit 1; }
python3 -I tools/ifma/adx.py > "$out"
cmp -s "$out" crates/secp256k1/src/kernel_adx.rs || { echo "adx: crates/secp256k1/src/kernel_adx.rs differs from tools/ifma/adx.py output" >&2; exit 1; }
