# Third-party material

sidewinder links no third-party code. It does contain data and test cases that come from other projects, and some of its code was written with another project's source open as the reference. This file lists each of them: where it came from, which version, under which licence, where it sits here, and the notice its licence asks for.

Each licence below was read from the project's own licence file or package metadata on 2026-12-22, not recalled.

Our own work is under MIT or Apache-2.0 at your option (LICENSE-MIT, LICENSE-APACHE). Two things are not:

- `toolchain/rattle-isa.patch` is **Apache-2.0 only**. See [Rattle](#rattle).
- The material listed under [Reproduced material](#reproduced-material) stays under its own licence.

## Reproduced material

### base/base
- Source: https://github.com/base/base, commit `9b2ddd64ae9bf68507e2f52aad1eb98b38e0bb50`. The first versions were written against v1.7.0 (`0558628`).
- Licence: MIT.
- Notice: Copyright (c) 2025 Base.
- What is here:
  - Constants read out of its source by the generators: chain configuration, activation times, fee parameters, predeploy addresses (`crates/chainspec`, `crates/l1fee`, `crates/ethwire/src/forkid.rs`).
  - Genesis files of Base mainnet and Base Sepolia (`crates/common/genesis-json/res/base.json` and `sepolia_base.json`, unchanged, compressed as `fixtures/*/genesis.json.gz`) and execution-layer bootnodes (`fixtures/*/bootnodes.txt`).
  - Consensus-layer bootnode records (`crates/clnet/src/bootnodes.rs`, and the test vectors of `crates/enr` and `crates/discv5`).
  - ABI signatures of Base's built-in contracts (`crates/native/src/sigs.rs`, written by `crates/native/vectors/gen_sigs.py`).
  - Deployment bytecode of the network upgrade deposits (`crates/derive/src/upgrade_code.rs`). See also [OP Stack contracts](#op-stack-contracts).
  - Unit-test cases transcribed into our vectors: FastLZ lengths, L1 fee and operator fee cases, BN254 pairing input limits, payload id cases, fork id cases, and one span batch fixture (`crates/fastlz`, `crates/l1fee`, `crates/bn254`, `crates/engine`, `crates/ethwire`, `crates/derive`).
  - Code written to behave exactly as its code does, with that code as the reference: `crates/native`, `crates/l1fee`, `crates/fastlz`, the Denim schedule and base fee rules in `crates/chainspec`, and the batch and deposit rules in `crates/derive`. `crates/derive/vectors/refcheck/main.rs` is ours and calls base/base as a library to produce expected verdicts.

### OP Stack contracts
- Source: https://github.com/ethereum-optimism/optimism, as compiled bytecode carried in base/base `crates/consensus/upgrades/src/bytecode/` at the commit above.
- Licence: MIT.
- Notice: Copyright 2020-2025 Optimism.
- What is here: the contract bytecode that the Ecotone, Fjord, Isthmus and Jovian upgrade deposits deploy (`crates/derive/src/upgrade_code.rs`). A node must produce these bytes to derive the chain. The EIP-4788 and EIP-2935 contracts in the same file come from those EIPs (CC0).

### FastLZ
- Source: https://github.com/ariya/FastLZ. We did not read it; we followed base/base `crates/common/flz/src/flz.rs`, which descends from it.
- Licence: MIT.
- Notice: Copyright (C) 2005-2020 Ariya Hidayat.
- What is here: the compressed-length routine of `crates/fastlz`.

### Brotli
- Source: https://github.com/google/brotli, tag v1.1.0, files `c/common/dictionary.bin`, `transform.c`, `transform.h`, `context.c`, `constants.c`. `crates/brotli/vectors/gen.py` downloads them and checks their SHA-256.
- Licence: MIT.
- Notice: Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
- What is here: the static dictionary (`crates/brotli/src/dictionary.rs`) and the transform, context and prefix-code tables (`crates/brotli/src/tables.rs`), converted to Rust arrays. The decoder itself is ours.

### reth zstd dictionaries
- Source: crate `reth-zstd-compressors` 0.8.2 (https://github.com/paradigmxyz/reth-core), files `transaction_dictionary.bin` and `receipt_dictionary.bin`.
- Licence: MIT OR Apache-2.0. We take it under MIT.
- Notice: Copyright (c) 2022-2026 Reth Contributors.
- What is here: both dictionaries as Rust arrays (`crates/staticfile/src/dictionaries.rs`), needed to read reth's static files.

### reth codecs
- Source: crates `reth-codecs` 0.8.2 and `reth-primitives-traits` 0.8.2 (https://github.com/paradigmxyz/reth-core).
- Licence: MIT OR Apache-2.0. We take it under MIT.
- Notice: Copyright (c) 2022-2026 Reth Contributors.
- What is here: one backwards-compatibility header vector, read from `reth-codecs` when the generator runs (`crates/mdbx/src/vectors.rs`). The decoders in `crates/mdbx` and `crates/staticfile` were written from the format those crates define.

### Ethereum execution spec tests
- Source: https://github.com/ethereum/execution-spec-tests, release v5.4.0, `fixtures_develop.tar.gz`.
- Licence: MIT.
- Notice: Copyright 2025 Ethereum Community.
- What is here: a subset of the state tests, re-encoded as Rust tables (`crates/eest/src/vectors.rs`, selected by `crates/eest/vectors/gen.py`). The full set is downloaded, never committed.

### Wycheproof
- Source: https://github.com/C2SP/wycheproof, the P-256 ECDSA cases as shipped in the crate `p256` 0.13.2 (`src/test_vectors/data/wycheproof.blb`, SHA-256 `2086114032e72c195e2c49c61f2377c27b141aac455dff8bac3128eaff048253`; the crate itself is Apache-2.0 OR MIT, Copyright (c) 2020-2023 RustCrypto Developers).
- Licence: Apache-2.0. The project has no NOTICE file.
- What is here: `crates/p256/vectors/wycheproof_p256.txt` and the cases named `wycheproof_*` in `crates/p256/src/vectors.rs`.
- Changes: decoded from the binary container to one text line per case, then re-encoded as inputs of the P256VERIFY precompile.

### c-kzg-4844 and kzg-rs
- Source: https://github.com/ethereum/c-kzg-4844, `src/trusted_setup.txt` as in the crate `c-kzg` 2.1.8 (SHA-256 `d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7`), and its `tests/verify_kzg_proof` cases as copied in the crate `kzg-rs` 0.2.9 (https://github.com/succinctlabs/kzg-rs).
- Licence: c-kzg-4844 is Apache-2.0 and has no NOTICE file. kzg-rs is MIT, Copyright (c) 2024 Bhargav Annem.
- What is here: the G1 points and two G2 points of the Ethereum KZG ceremony, and tables computed from them (`crates/kzg/src/ceremony.rs`, `cells_setup.rs`, `constants.rs`, `lines.rs`); a subset of the proof cases (`crates/kzg/src/vectors.rs`).
- Changes: points reordered and converted to our field representation; cases re-encoded as precompile inputs.

### revm
- Source: crate `revm-precompile` 43.0.3 (https://github.com/bluealloy/revm).
- Licence: MIT.
- Notice: Copyright (c) 2021-2026 draganrakita.
- What is here: test cases transcribed from its BN254 and P-256 tests (`revm_*` and `daimo_*` cases in `crates/bn254/src/vectors.rs` and `crates/p256/src/vectors.rs`). Its source was also the reference for precompile gas rules and input handling in `crates/bn254`, `crates/bls12_381`, `crates/kzg`, `crates/modexp` and `crates/p256`.

### daimo-eth/p256-verifier
- Source: https://github.com/daimo-eth/p256-verifier, by way of the revm tests above.
- Licence: MIT.
- Notice: Copyright (c) 2023 Renaud Dubois (Ledger). Copyright (c) 2023 Daimo, Inc.
- What is here: the `daimo_*` cases in `crates/p256/src/vectors.rs`.

### alloy
- Source: crate `alloy-rpc-types-engine` 2.5.0 (https://github.com/alloy-rs/alloy).
- Licence: MIT OR Apache-2.0. We take it under MIT. Its MIT licence file carries no copyright line; the authors are the alloy contributors.
- What is here: execution payload JSON from its tests (`ALLOY_V3_PAYLOADS` in `crates/engine/src/vectors.rs`). `alloy-eips` 2.5.0 and 2.8.0 and `alloy-hardforks` 0.4.11 were read for base fee and blob fee constants.

### sigp/discv5
- Source: https://github.com/sigp/discv5, commit `7663c00ee0837ea98547caaedede95d9d6736f4d`.
- Licence: Apache-2.0. The project has no NOTICE file.
- What is here: message encoding cases from the tests in its `src/rpc.rs` (`crates/discv5/src/vectors.rs`).
- Changes: transcribed into our vector format.

### eth-clients/hoodi
- Source: https://github.com/eth-clients/hoodi, commit `766d69ecc412b969d036535df8ef88e30e175113`.
- Licence: MIT.
- Notice: Copyright (c) 2025 eth-clients.
- What is here: the consensus-layer bootnode records (`HOODI` in `crates/clnet/src/ethereum_bootnodes.rs`) and the fork epochs, fork versions and blob schedule of the network (`crates/beacon/src/config.rs`).

### blst
- Source: https://github.com/supranational/blst, `bindings/vectors/hash_to_curve/BLS12381G1_XMD_SHA-256_SSWU_NU_.json` and the G2 file beside it. They hold the cases of RFC 9380, appendices J.9.2 and J.10.2.
- Licence: Apache-2.0. The project has no NOTICE file.
- What is here: those cases, in `crates/bls12_381/src/vectors.rs`.
- Changes: transcribed into our vector format.

### arkworks
- Source: crate `ark-bls12-381` 0.6.0 (https://github.com/arkworks-rs/algebra).
- Licence: MIT OR Apache-2.0. We take it under MIT. Its MIT licence file carries no copyright line; the authors are the arkworks contributors.
- What is here: the curve generators and the RFC 9380 isogeny coefficients were read from its source by machine and checked by our generator before use (`crates/bls12_381/src/constants.rs`).

### RustCrypto aes-gcm
- Source: crate `aes-gcm` 0.10.3, `tests/aes128gcm.rs`.
- Licence: Apache-2.0 OR MIT. We take it under MIT.
- Notice: Copyright (c) 2019 The RustCrypto Project Developers.
- What is here: NIST CAVS AES-GCM cases as transcribed there (`NIST_CASES` in `crates/aesgcm/src/vectors.rs`). The cases themselves are a work of the United States government.

### Rattle
- Source: https://github.com/anthropics/rattle, commit in `toolchain/RATTLE_COMMIT`.
- Licence: Apache-2.0.
- Notice: Rattle. Copyright 2026 Anthropic PBC. This product includes software developed at Anthropic PBC.
- What is here: `toolchain/rattle-isa.patch`. A patch carries lines of the file it changes, so this file contains Rattle source next to our additions. It is therefore under Apache-2.0 only, not MIT.
- Changes: the patch is the list of changes. It adds 19 AVX-512 instructions to Rattle's assembler model.
- Rattle itself is not in this repository. `toolchain/setup.sh` fetches it.

## The MIT licence

The projects above that are marked MIT are used under these terms, each with its own copyright line as given:

```
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## The Apache licence

The text of the Apache License, Version 2.0 is in LICENSE-APACHE. It applies to the material marked Apache-2.0 above.

## Specifications, public data and tool output

These need no notice. They are listed so that the origin of every expected value can be traced. The generator of each crate (`crates/NAME/vectors/gen.py`) names its sources in detail.

| Source | Terms | Used for |
|---|---|---|
| Ethereum Improvement Proposals | CC0 | Test cases printed in EIP-8, EIP-778, EIP-2124, EIP-6122 and EIP-7607; system contract bytecode of EIP-2935 and EIP-4788; the rules themselves |
| OP Stack specifications (ethereum-optimism/specs) | CC0 | Derivation, fee and upgrade rules |
| ethereum/consensus-specs at commit `df787fc2e6dd3d4d7ee11612c9204b76f5da542f`, and its test release | CC0 | The rules of `crates/beacon` and `crates/lightclient`; one light client chain and the custody group cases in their vectors |
| eth-clients/mainnet and eth-clients/sepolia | CC0; Unlicense | Bootnode records and network configurations (`crates/clnet/src/ethereum_bootnodes.rs`, `crates/beacon/src/config.rs`) |
| IETF RFCs 6979, 7748, 7932, 8439 and 9380 | Test values of published standards | Vectors of the signature, key exchange, cipher, compression and hash-to-curve code |
| ethereum/devp2p, `discovery/discv5/discv5-wire-test-vectors.md` at commit `9a2eb4d5b9f652063eb28e55753fb877a311e07d` | A protocol specification; its repository has no licence file | discv5 packet and key derivation vectors |
| NIST P-256 parameters and CAVS vectors | United States government work | `crates/p256`, `crates/aesgcm` |
| Ethereum KZG ceremony output | Public parameters of the protocol | `crates/kzg` (through c-kzg-4844, above) |
| Base and Ethereum mainnet blocks, receipts, state and peer messages | Public chain data, read from our own nodes | Most execution, trie, network and fee vectors |
| Linux system call numbers | Facts about an interface | `crates/sys`, `crates/sysraw` |
| The devnet genesis file that base/base-bench writes | Tool output: chain parameters and the EIP system contracts | One case of the `crates/genesis` vectors |

Expected values are also produced by running other programs as oracles when a generator runs: OpenSSL, Foundry's `cast` and `anvil`, the `zstd` command, libmdbx (driven by our `crates/mdbx/vectors/mkdb.c` to write a small test database), base-reth-node (genesis hashes and captured RPC answers) and Python's standard library. Their output is in the vectors; none of their code is.

## go-ethereum

Nothing from go-ethereum (LGPL-3.0) is in this repository. An earlier revision took fork id test cases from its test table. They were replaced by the cases printed in EIP-2124, EIP-6122 and EIP-7607 and by cases computed from the rules of those EIPs (`crates/ethwire/vectors/eip_forkid.py`, `gen.py`), and the fork id check in `crates/ethwire/src/forkid.rs` was rewritten from the rules in EIP-2124.
