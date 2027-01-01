# sidewinder

A zero-dependency Base node and block builder in Rattle's Rust dialect. The aim is the fastest Base block builder; say only what a measurement in this repository shows.

## Non-negotiable rules

1. **Trunk only.** Commit and push directly to `main`. Never open pull requests and never create long-lived branches. Local throwaway branches and worktrees for experiments are fine; only `main` is ever pushed.
2. **Every pushed commit works.** Before `git push`, the commit must build and pass the gates in [Verification before push](#verification-before-push). A red `main` is the worst possible state; if one slips through, fix forward immediately.
3. **Zero dependencies.** No third-party code in the node. The only external inputs are the Rattle toolchain (pinned in `toolchain/RATTLE_COMMIT`), the Linux kernel ABI, and, while unavoidable, the libc/Rust image that Rattle's FFI links. Every algorithm (keccak, secp256k1, BN254, BLS12-381, KZG, brotli, snappy, RLP, trie, EVM, devp2p, libp2p, JSON-RPC, HTTP) is implemented here.
4. **Simplicity first.** The smallest program that does the job wins: one path per job, state as enums that carry their data, no switches for experiments. `tools/simple.py` counts lines, branches and strict lints per crate, and no count may rise ([docs/CONVENTIONS.md](docs/CONVENTIONS.md#simplicity)).
5. **No comments in code.** Names carry meaning. Rationale lives in `docs/`, never in source files. Rattle contracts (`requires`/`ensures`) and AnTT specs are not comments; write them generously.
6. **Prove as much as possible.** Crates are proved by default (`rattle_library` with proofs on). A crate may be `proved = False` only if it is FFI glue, JIT-generated code plumbing, or an explicitly time-boxed prototype listed in `docs/UNPROVED.md` with the reason and an exit plan. Never weaken a contract, add `requires` or axioms to make a proof pass.
7. **No tautological tests.** A test must be able to fail for a real bug: differential tests against the reference node or official vectors, round-trips through independent implementations, regression fixtures from mainnet. Do not test that a constructor constructs or that a getter gets. Where a proof states the property, don't also test it.
8. **Working notes stay out of this repository.** Keep a log of each session outside it: what was tried, measurements with their method, what worked, what failed and why. **Never commit that log here, nor notes about other projects, private experiments or the machine you work on.** What is stated here must be true at the commit that states it and reproducible from it.

## Resuming work

Start every session by reading `docs/STATE.md`: what works, what does not and what is next. Change its lines when they stop being true. Measurements go in the design document of the part they belong to, not there. `docs/README.md` maps the documents. Tokens are the scarce resource, time is not, so prefer deterministic tools (scripts in `tools/`, harnesses, gates) over repeated reasoning, and script anything done twice.

## Verification before push

Run `tools/gate.sh` from the repo root. It must exit 0. With the Rattle toolchain installed it proves every crate in `tools/rattle_green.txt` and runs their tests; without it the gate says `stand-in mode` and proves nothing. It always builds and tests every crate with rustc, checks that the tools compile, and runs `tools/fixtures/*.sh`. The state tests run only when `EEST_FIXTURES` is set. If you changed hot code, include a before/after measurement of our own code in the commit message.

## Layout

| Path | Contents |
|---|---|
| `crates/` | Rattle crates, one Bazel package each: `src/`, and `vectors/` with the generator of the test vectors. Only `sys` has `proofs/` |
| `tools/` | Dev tooling: gate script, fixture capture, replay, benchmark harnesses |
| `fixtures/large/` | Local data: captured blocks and downloaded test sets. Never committed |
| `docs/` | Architecture, design notes, protocol notes, `UNPROVED.md` |
| `toolchain/` | Pinned Rattle commit, our patch to it, and the setup script |

## Toolchain

Rattle and AnTT are not Rust, Lean or Agda. Before writing any `.rt` or `.antt`, read the upstream skills in `toolchain/rattle/skills/rattle/SKILL.md` and `toolchain/rattle/skills/antt/SKILL.md` (the `toolchain/rattle` symlink is created by `toolchain/setup.sh`). Then read `docs/RATTLE_NOTES.md`, which records what we have learned the hard way.

Bazel (bazelisk) drives builds and proofs. `bazel run //crates/NAME:NAME.dev -- --only PREFIX` rechecks quickly; a plain `bazel build` is the verdict.

## Oracles

Generators and some tools read a Base mainnet node, an Ethereum mainnet node and a beacon node as reference oracles and fixture sources. Their addresses come from the environment (`SW_BASE_RPC`, `SW_L1_RPC`, `SW_L1_BEACON`; docs/CONVENTIONS.md lists the other variables). Use them read-only. Never send transactions through them, and never write to their data directories.

## Working with subagents

Scoped implementation work may be delegated to cheaper models. Give them a precise spec, the contract to meet, the files they own, and the gate to pass. Review their diff before it lands on `main`; never let a subagent push.
