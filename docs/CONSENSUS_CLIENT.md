# The consensus client inside the L1 node

Machine-oriented. With `--checkpoint ROOT` the Ethereum node is both halves of a node: it keeps the beacon state, imports every beacon block by the full rules, chooses the head itself and tells its own execution layer, all in one process. The state and its transition: [CONSENSUS.md](CONSENSUS.md).

It does not propose blocks and does not attest: there are no validator duties and no keys.

## Threads

| thread | does | files |
|---|---|---|
| `beacon-net` | peers, gossip, requests, range sync | `crates/beaconnet`, `tools/node/beacon_net.rs` |
| `beacon-chain` | the only owner of the state, the fork choice, the queues and the store; decides | `crates/beaconchain`, `tools/node/beacon_chain.rs` |
| `beacon-check-N` | signatures, cells and hashes: gossip in batches, pieces of a range, sidecars | `tools/node/beacon_checks.rs` |
| `beacon-serve` | reads blocks and sidecars for other peers | `tools/node/beacon_serve.rs` |
| `beacon-sums` | adds up the keys of the coming epoch's committees | `tools/node/beacon_full.rs` |
| `beacon-states` | writes states to disk | `tools/node/beacon_full.rs` |

Threads talk through queues. Nothing but `beacon-chain` changes the chain, so there are no locks around it, and nothing slow happens there: a block costs its state transition and one pairing batch.

## Start

- `--checkpoint ROOT`, a finalized beacon block, is all that has to be trusted. The light client starts from it and vouches for a newer final block; the state of that block (`--checkpoint-state FILE`; `./sidewinder state NETWORK FILE` fetches one with `curl` from public checkpoint servers) may come from anyone, and must hash to the root in the block.
- The state is kept as `state-SLOT.state` in `<datadir>/beacon`. One is written at the first slot of every sixteenth epoch. After a restart the newest one that is final is the anchor, the blocks after it come from the own store, and the network supplies the rest.
- An anchor is the last block at or before the first slot of an epoch, as the fork choice asks for.
- Until the head is near, blocks come in ranges from several peers at once with their columns and envelopes; gossip other than blocks, columns and payloads is ignored so long.

## A block

1. Gossip rules (`crates/gossiprules`): cheap ones on the chain thread, signatures on the workers. A good one is forwarded and handed on at once, and its payload goes to the execution layer in parallel.
2. The state transition, with every signature of the block in one batch.
3. Data: the node keeps the block back until every column that it samples is there and its cells hold (`Gathering`). Missing ones are asked for by root. From Gloas on the block goes ahead and its payload waits for the columns instead.
4. Fork choice (`crates/forkchoice`): the block's own votes, votes from gossip, proposer boost, and from Gloas on the payload's status and the votes about it.
5. The new head, the justified block as the safe one, and the finalized one go to the execution layer. A payload it finds invalid takes the block and its descendants out of the tree.

The gossip rules take three steps. A look reads the bytes and answers at once where it can; refusals that need no signature come first. A claim names the signatures and cells still to be checked, and those of many messages are checked in one batch with random weights. A settle records what was accepted. The node carries the topics that a node without validators needs: blocks, aggregated attestations, data columns, and from Gloas on execution payloads and votes about them. All networking cases of the specification's tests for these topics pass for Fulu and Gloas, in both presets.

A block of another branch makes the walker (`crates/beaconchain/src/walker.rt`) undo blocks up to the common ancestor and apply the others. There is one state in memory.

## Kept on disk

`crates/beaconstore`: blocks, envelopes and columns as they were on the wire, so serving them is a copy. Blocks and envelopes stay, columns for 4,096 epochs, blocks of dead branches are dropped when finality passes them. The node custodies the groups that its key gives it, tells its peers from which slot it has blocks, and answers by root and by range.

## Alone

`./sidewinder consensus --network ethereum|sepolia|hoodi --datadir DIR --checkpoint ROOT` runs the client without an execution layer (payloads count as not yet checked).

## When something is wrong

- Bytes from peers never end the process: they are refused, and whoever sent them pays for it. A block, column or envelope that was asked for by root is compared with that root first.
- Queues have limits: gossip not yet judged (24,576 messages or 48 MB, twice that for blocks, columns and payloads), messages and blocks that wait for something, open requests, segments of a range. What does not fit is ignored.
- A state of the chain that should not exist (`W lost` in the log) makes the chain thread begin again from its own folder, which takes seconds; the network stays up. After six times within an hour the node ends with the reason.
- A disk that fails, or a finality of the sync committee that contradicts our own finalized block, ends the node at once.
- Undo reaches back 1,536 slots. If the chain goes longer than that without finality, a move to a branch from below needs a new checkpoint.
