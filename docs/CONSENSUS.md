# The beacon state and its transition

Machine-oriented. The first step of a consensus client inside the node: the whole `BeaconState` of Fulu and Gloas and `state_transition`, checked against every case of consensus-specs v1.7.3 that this step covers and against the state roots of real blocks. docs/BEACON.md describes the light client, which stays as it is.

## What is there

- `crates/beaconstate`: presets (a value at run time, so the minimal preset runs on the same code), the configuration of a network (`Config::of(&Network)` for mainnet, Sepolia and Hoodi), the state of Fulu and of Gloas, SSZ in both directions, the hash tree root, proofs of a field (`prove`), and the undo journal. No rules.
- `crates/statetransition`: slots, the epoch, the block and its operations, the upgrade to Gloas, committees and shuffling, signature sets. No input or output and no clock. Whether an execution payload is valid is a question to the caller (`Checks::execution_valid`).
- `tools/consensus`: runs the official cases and replays real blocks.

Not there: the rules before Fulu (a state of Electra cannot be read, so the cases `fulu/fork` and `fulu/transition` are listed as not covered) and validator duties. Fork choice, the network and the store are described in docs/CONSENSUS_CLIENT.md.

## The state

- Columns, not a list of structs: one column a field of a validator (keys, credentials, effective balance, slashed, four epochs), one each for balances, inactivity scores and the participation of the two epochs. An epoch is 4 bytes in its column; the few that do not fit are kept beside it.
- Every change goes through a setter. It notes the old value in the journal and marks the chunk in the hash tree (`crates/hashtree`). `root()` hashes what was marked since the last call.
- `mark()` and `undo_to(mark)`: the state as it was at the mark, byte for byte, root included. There is one state; a walk to another branch undoes blocks and applies others. `forget_before(mark)` drops the journal up to a final block.
- A block that is refused leaves the state as it was: `state_transition` and `parsed_transition` undo to their own mark.
- Sums that the rules ask for at every block (the balance of the target voters of both epochs) are kept beside the state and go through the journal like a field. `unrealized_checkpoints` reads justification after a block from them without a pass over the validators.
- Public keys are decompressed when first used and kept; `warm_points` does it for many on several threads.

## The transition

- `state_transition(ctx, state, signed, checks)` moves the state to the slot of the block when it is not there yet, so a caller can do that with `process_slots(ctx, state, slot)` before the block is there. After a boundary, `state.root()` hashes what the boundary changed; called at that point, the first block of the epoch costs what any block costs.
- `parsed_transition` takes a block that was parsed before (`views::parse_signed`), for a caller that has read it for other reasons.
- The epoch is one pass over the validators in parts on several threads (inactivity, rewards and penalties, registry, slashings), then the deposits and consolidations, then one pass for the effective balances, which also gives the sums and the active list of the next epochs. Rewards come from a table by effective balance. The threads are those of `state.threads()`; one thread gives the same state.
- Signatures: every operation puts (message, keys, signature) into a set, and `signatures::verify` checks the set as one batch with random factors from a seed of the caller, on the threads of the context. With `Checks::signatures` off nothing is collected. Deposits are the exception: a wrong signature there is not a refusal, so each is checked by itself.
- `Context` holds what depends on the state but is not in it (shufflings, active lists, total balances, proposers). It is dropped when the state says it has changed otherwise than forward (`generation()`), which every undo does.
- The context collects what the fork choice needs from a block: per attestation its data and attesters, payload attestations with their places in the committee, the validators that attester slashings name, and every validator the block slashed (`take_votes`).
- Gloas: `gloas::payload_committee` gives the committee of a slot. An envelope is checked against its block by `gossiprules::envelope`.
- A refusal is a `Refusal` with its reason. Numbers from the network are added and multiplied with checks; what the specification asserts is a refusal, not a panic.

## Proved

`crates/statetransition/src/math.rt` states what its functions compute, and Rattle proves it for every input; the words are in `crates/statetransition/specs`, written after consensus-specs. docs/PROOFS.md has the row. In short: the integer square root is the largest number whose square fits; the churn limit, the step of the exit and consolidation queues, the base reward, the reward and penalty of a flag, the inactivity penalty, the slashing penalty and the band of the effective balance are the formulas of the specification, and none of them overflows without saying so; who is counted in an epoch, and when two thirds are reached.

The shuffle: the partner of an index in a round is `(pivot + count - index) mod count` without overflow for any count, and it leads back to the index. From that alone `proofs/Lib.antt` shows (`shuffle-back`) that any number of rounds can be taken back, whatever the bits and the pivots are, so `compute_shuffled_index` is a permutation of the indices below the count. Not proved: that the loop in `shuffle.rs` is such a sequence of rounds (it reads its bits from SHA-256), and that `shuffle_list` gives the same order; tests compare the two for every index of lists up to 8,191 and on 1, 3, 8 and 200 threads.

## Checked

- Official cases, both presets, every case of `ssz_static`, `epoch_processing`, `operations`, `rewards`, `sanity`, `random`, `finality`, `gloas/fork`, `gloas/transition`, `merkle_proof` and the state cases of `light_client/single_merkle_proof`: and, with the crates of docs/CONSENSUS_CLIENT.md and docs/BEACON.md, those of `fork_choice`, `networking` and `light_client`: 21,022 run and pass. A `light_client/sync` case runs up to its first forced update, which this client never makes. A case that must be refused has to be refused. Each case that changes a state runs on one and on three threads, and after it, valid or not, undo has to give back the state before it with its root. On the way the sums kept beside the state are compared with a count, the unrealized checkpoints with those of the specification's function, the batch of signatures with single checks, and the transition as a whole with a parsed block, its slots gone to beforehand for every second one.
- 1,089 cases are named and counted as not covered: `fast_confirmation`, `sync`, the three of `fork_choice` about the head a proposer builds on, the topics of `networking` for validators and builders, `light_client/update_ranking`, and `fulu/fork` and `fulu/transition`, which begin in Electra. A runner or handler the tool does not know is a failure.
- Bent blocks: of every block of a valid `sanity`, `random` or `finality` case the runner makes 16 copies with a bit, a byte, a word or the length changed and applies each without signatures. A copy is refused or applied and undone; either way nothing may panic (the tool is built with overflow checks) and the state has to be as before. About 29,000 copies, half of them refused. A copy whose slot lies more than 64 slots ahead is left out: `process_slots` goes to the slot it is given, so a caller has to bound the slot of a block with its clock.
- `replay`: blocks of mainnet (Fulu), Sepolia and Hoodi (Gloas) from a state on, every state root compared, with signatures and without, then all blocks undone and the first root compared.
- `crates/beaconstate/src/tests.rs`: random setters, marks and undos on the columns against plain vectors, in both forks. `crates/statetransition/src/tests.rs`: the arithmetic at its edges, the shuffle, and two rules on a small state built from a blank one.

## Planted bugs

79 bugs were planted one at a time, each a small change of one rule. The official cases ran on every one of them outside the proved arithmetic, the unit tests on every bug in undo and on every bug the cases let through.

| planted in | bugs | caught by the official cases | caught otherwise | caught by nothing at first |
|---|---|---|---|---|
| the epoch (`epoch.rt`, `math`, `registry.rt`, builder payments) | 30 | 26 | | 4 |
| operations and the block (`operations.rt`, `block.rt`, `gloas.rt`, `registry.rt`) | 31 | 29 | | 2 |
| undo (`state.rs`, `journal.rs`) | 13 | 10 | 3 by the tests of `beaconstate` alone (flags of one call undone in forward order, swapped effective balances not put back, one entry too many left when the journal's start is forgotten) | 0 |
| the proved arithmetic (`math.rt`) | 5 | | 5 refused by the proofs | 0 |

The six that nothing caught, and what catches them now:

- A slashed validator counted for one epoch too long (`previous_epoch + 1 < withdrawable_epoch`). Now a function with a contract and a test at the edge.
- Justification with exactly two thirds of the balance. The same.
- Gloas's consolidation churn not rounded down to a whole increment. The same.
- No slashing penalty for a slashed validator that is ejected in the very epoch and so gets the withdrawable epoch of the penalty. This needs a withdrawability delay that no network has; a test builds such a state.
- An attestation whose target epoch is not the epoch of its slot. The official cases refuse theirs only because its signature is then by another committee; a test applies such an attestation without signatures.
- An attestation of the block's own slot. No difference can be seen: the lookup of the block root at that slot refuses it as well.

## Tools

- `python3 -I tools/consensus/run.py cases ARCHIVE.tar.gz... [--fork fulu|gloas] [--preset mainnet|minimal] [--only RUNNER[/HANDLER]] [--case TEXT] [--threads N] [--show N]`: runs the cases of a release, read from its archive without unpacking it to disk. Prints for each handler how many ran, passed, failed and are not covered, the cases of other forks as not run, and exits with 1 on any failure.
- `python3 -I tools/consensus/run.py replay FOLDER [--signatures on|off|both] [--threads N] [--blocks N] [--no-undo]`: `FOLDER` holds `state-SLOT.ssz` and `block-SLOT.ssz` files. Prints the time of a block (p50, p99, max), of the first block of an epoch, of the slots over an epoch boundary, and the memory.
- The tool is built with overflow checks.

