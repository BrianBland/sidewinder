# toolchain

- `RATTLE_COMMIT`: the commit of [Rattle](https://github.com/anthropics/rattle) that the proofs are checked with.
- `rattle-isa.patch`: our change to Rattle at that commit. It adds 19 AVX-512 instructions to the assembler model.
- `setup.sh`: fetches Rattle at that commit, applies the patch, builds the compiler and links it as `toolchain/rattle`.

## Licence of the patch

`rattle-isa.patch` is under the Apache License 2.0 only, not under MIT. A patch carries lines of the files it changes, so this one contains Rattle source (Copyright 2026 Anthropic PBC) next to our additions. Everything else in this directory is under MIT or Apache-2.0 at your option, like the rest of the repository. See [THIRD_PARTY.md](../THIRD_PARTY.md).
