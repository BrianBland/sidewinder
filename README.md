# sidewinder

A zero-dependency Base node and block builder, written in [Rattle](https://github.com/anthropics/rattle), aiming to be the fastest Base block builder on earth.

Status:
- Follows Base mainnet at the tip from its own state store (coil) and incremental state-root engine (rootd). Every block is executed and its state root, receipts root, bloom and gas are checked against the header.
- Serves the Engine API as a sequencer (builds and seals payloads) and as a validator (newPayload). base-bench's base-mainnet-simulation workload passes end to end, both sidewinder to sidewinder and with base-reth-node validating sidewinder-built blocks.
- Execution: serial with parallel prewarm (simulation of the block's txs against the pre-block state, with value prediction for read-modify-write slots), or speculative parallel (sched).
- JSON-RPC: eth_call, eth_estimateGas and the usual eth_* reads.

See [docs/](docs/). [docs/STATE.md](docs/STATE.md) is the progress snapshot.
