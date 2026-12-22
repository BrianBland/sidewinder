# sidewinder

A zero-dependency Base node and block builder, written in [Rattle](https://github.com/anthropics/rattle), aiming to be the fastest Base block builder on earth.

Status:
- Follows Base mainnet at the tip from its own state store (coil) and incremental state-root engine (rootd). Every block is executed and its state root, receipts root, bloom and gas are checked against the header.
- Syncs from public peers, from a state snapshot or from the genesis block. The genesis path has been run over the first 2.7 million blocks, not yet to the tip.
- Reads L1 itself (`--l1`): derives the chain from the batches posted there, knows which blocks are safe and finalized without a consensus client, and keeps building from L1 when the sequencer goes quiet.
- Serves the Engine API as a sequencer (builds and seals payloads) and as a validator (newPayload). base-bench's base-mainnet-simulation workload passes end to end, both sidewinder to sidewinder and with base-reth-node validating sidewinder-built blocks.
- Executes a block's transactions speculatively on several cores and commits them in order. A run that meets a cold read continues past it to find the next ones.
- JSON-RPC: eth_call, eth_estimateGas and the usual eth_* reads.

[docs/STATE.md](docs/STATE.md) is the detailed progress snapshot.

## Reading order
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): what exists and how it fits together, including what is missing.
- [docs/PROOFS.md](docs/PROOFS.md): what is proved and what is only tested.
- [docs/NODE.md](docs/NODE.md): running it.

It is experimental. It has followed mainnet for a long time without a wrong block, but it has had one kind of user: its authors, on one machine.

## License
Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
