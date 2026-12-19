# Functional-correctness theorems

Status values: `proved` (plain `bazel build //crates/X/...` verdict), `trial` (`X.dev` passed, no build verdict yet), `partial`, `blocked`, `not started`.
Spec files are `crates/X/specs/*.antt`; they use only ℕ and `List ℕ` and never name the implementation.

## hex

| id | statement | where | proof | status |
|---|---|---|---|---|
| hex.encode_into.spec | `encode_into(input, output)`: `output.new ≡ output.old ++ specs.encode input.now`, with `encode [] = []`, `encode (b ∷ r) = hex_digit (b / 16) ∷ hex_digit (bit_and b 15) ∷ encode r`, `hex_digit n = get_or "0123456789abcdef" n 0` | contract in `crates/hex/src/codec.rt`, spec in `crates/hex/specs/Lib.antt` | `crates/hex/proofs/Invariants.antt` (loop invariant `output ++ encode (drop index input) ≡ output0 ++ encode input`), default ruleset in `crates/hex/proofs/Lib.antt` | trial: `bazel run //crates/hex:hex.dev` printed `hex passes its trial`, and `tools/rustc_check.py hex` passed; no `bazel build` verdict and no `bazel test` run. Not in the tree: the change is `patch-k-hex-unverified.patch`, held by the lead until a build verdict exists |
| hex.encode.length | `length (encode bytes) ≡ 2 * length bytes` | none in tree | drafted as induction with `omega`, never checked | not started |
| hex.roundtrip | `decode(encode(b)) = Ok b` | none | none | not started; needs `decode_into` in `codec.rt`, a spec `unhex`, and an invariant relating the `seen` OR-accumulator to "every digit so far is valid" (`bit_or a b < 16 ↔ a < 16 × b < 16` for the table's range `{0..15, 255}`) |
| hex.decode.rejects | odd length gives `Err OddLength`, a non-hex byte gives `Err InvalidDigit` | none | none | not started; same prerequisites |

Scope note for the held patch: `encode_prefixed`, `encode_to_slice` and the quantity codecs stay in `lib.rs` without contracts. Under rustc (`tools/rustc_check.py`) `encode_into` comes from `src/standin.rs`, a clause-free copy of the same body.

## rlp, ssz, snappy, fastlz, trie, modexp, blake2f, ripemd160, chainspec

Not started. No functional theorem exists; safety proofs only. Each needs the `.rt` + stand-in split described in `docs/RATTLE_NOTES.md` ("Functional contracts on wave A code") before any contract can be stated.
