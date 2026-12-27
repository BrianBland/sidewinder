# The beacon state and its transition

Machine-oriented. The first step of a consensus client inside the node: the whole `BeaconState` of Fulu and Gloas and `state_transition`, checked against every case of consensus-specs v1.7.3 that this step covers and against the state roots of real blocks. docs/BEACON.md describes the light client, which stays as it is.

## What is there

- `crates/beaconstate`: presets (a value at run time, so the minimal preset runs on the same code), the configuration of a network (`Config::of(&Network)` for mainnet, Sepolia and Hoodi), the state of Fulu and of Gloas, SSZ in both directions, the hash tree root, proofs of a field (`prove`), and the undo journal. No rules.
- `crates/statetransition`: slots, the epoch, the block and its operations, the upgrade to Gloas, committees and shuffling, signature sets. No input or output and no clock. Whether an execution payload is valid is a question to the caller (`Checks::execution_valid`).
- `tools/consensus`: runs the official cases and replays real blocks.

Not there: the rules before Fulu (a state of Electra cannot be read, so the cases `fulu/fork` and `fulu/transition` are listed as not covered), fork choice, the network, validator duties, `ATTESTER_SLASHINGS_DISABLED_EPOCH`, and a store. The node does not use these crates yet.

## The state

- Columns, not a list of structs: one column a field of a validator (keys, credentials, effective balance, slashed, four epochs), one each for balances, inactivity scores and the participation of the two epochs. An epoch is 4 bytes in its column; the few that do not fit are kept beside it.
- Every change goes through a setter. It notes the old value in the journal and marks the chunk in the hash tree (`crates/hashtree`). `root()` hashes what was marked since the last call.
- `mark()` and `undo_to(mark)`: the state as it was at the mark, byte for byte, root included. There is one state; a walk to another branch undoes blocks and applies others. `forget_before(mark)` drops the journal up to a final block.
- A block that is refused leaves the state as it was: `state_transition`, `block_transition` and `parsed_transition` undo to their own mark.
- Sums that the rules ask for at every block (the balance of the target voters of both epochs) are kept beside the state and go through the journal like a field. `unrealized_checkpoints` reads justification after a block from them without a pass over the validators.
- Public keys are decompressed when first used and kept; `warm_points` does it for many on several threads.

## The transition

- `process_slots(ctx, state, slot)` and `block_transition(ctx, state, signed, checks)` are apart, so a caller can move the state to the next slot before the block is there. After a boundary, `state.root()` hashes what the boundary changed; called at that point, the first block of the epoch costs what any block costs.
- `parsed_transition` takes a block that was parsed before (`views::parse_signed`), for a caller that has read it for other reasons.
- The epoch is one pass over the validators in parts on several threads (inactivity, rewards and penalties, registry, slashings), then the deposits and consolidations, then one pass for the effective balances, which also gives the sums and the active list of the next epochs. Rewards come from a table by effective balance. The threads are those of `state.threads()`; one thread gives the same state.
- Signatures: every operation puts (message, keys, signature) into a set, and `signatures::verify` checks the set as one batch with random factors from a seed of the caller, on the threads of the context. With `Checks::signatures` off nothing is collected. Deposits are the exception: a wrong signature there is not a refusal, so each is checked by itself.
- `Context` holds what depends on the state but is not in it (shufflings, active lists, total balances, proposers). It is dropped when the state says it has changed otherwise than forward (`generation()`), which every undo does.
- On request the context collects what the fork choice needs from a block: per attestation its data and attesters, payload attestations with their places in the committee, the validators that attester slashings name, and every validator the block slashed (`collect_votes`, `take_votes`).
- Gloas: `gloas::verify_execution_payload_envelope` checks an envelope against the state after its block and returns the payload's block hash; `gloas::payload_committee` gives the committee of a slot.
- A refusal is a `Refusal` with its reason. Numbers from the network are added and multiplied with checks; what the specification asserts is a refusal, not a panic.

## Proved

`crates/statetransition/src/math.rt` states what its functions compute, and Rattle proves it for every input; the words are in `crates/statetransition/specs`, written after consensus-specs. docs/PROOFS.md has the row. In short: the integer square root is the largest number whose square fits; the churn limit, the step of the exit and consolidation queues, the base reward, the reward and penalty of a flag, the inactivity penalty, the slashing penalty and the band of the effective balance are the formulas of the specification, and none of them overflows without saying so; who is counted in an epoch, and when two thirds are reached.

The shuffle: the partner of an index in a round is `(pivot + count - index) mod count` without overflow for any count, and it leads back to the index. From that alone `proofs/Lib.antt` shows (`shuffle-back`) that any number of rounds can be taken back, whatever the bits and the pivots are, so `compute_shuffled_index` is a permutation of the indices below the count. Not proved: that the loop in `shuffle.rs` is such a sequence of rounds (it reads its bits from SHA-256), and that `shuffle_list` gives the same order; tests compare the two for every index of lists up to 8,191 and on 1, 3, 8 and 200 threads.

## Checked

- Official cases, both presets, every case of `ssz_static`, `epoch_processing`, `operations`, `rewards`, `sanity`, `random`, `finality`, `gloas/fork`, `gloas/transition`, `merkle_proof` and the state cases of `light_client/single_merkle_proof`: 20,259 run and pass. A case that must be refused has to be refused. Each case that changes a state runs on one and on three threads, and after it, valid or not, undo has to give back the state before it with its root. On the way the sums kept beside the state are compared with a count, the unrealized checkpoints with those of the specification's function, the batch of signatures with single checks, and the transition as a whole with slots and block apart and with a parsed block.
- The envelopes of the Gloas `fork_choice` cases are checked against `verify_execution_payload_envelope` (58 of them); the rest of those cases belongs to a later step.
- 1,852 cases are named and counted as not covered: the handlers of later steps (`fork_choice`, `fast_confirmation`, `networking`, `sync`, three of `light_client`), and `fulu/fork` and `fulu/transition`, which begin in Electra. A runner or handler the tool does not know is a failure.
- Bent blocks: of every block of a valid `sanity`, `random` or `finality` case the runner makes 16 copies with a bit, a byte, a word or the length changed and applies each without signatures. A copy is refused or applied and undone; either way nothing may panic (the tool is built with overflow checks) and the state has to be as before. About 29,000 copies, half of them refused. A copy whose slot lies more than 64 slots ahead is left out: `process_slots` goes to the slot it is given, so a caller has to bound the slot of a block with its clock.
- `replay`: blocks of mainnet (Fulu), Sepolia and Hoodi (Gloas) from a state on, every state root compared, with signatures and without, then all blocks undone and the first root compared.
- `crates/beaconstate/src/tests.rs`: random setters, marks and undos on the columns against plain vectors, in both forks. `crates/statetransition/src/tests.rs`: the arithmetic at its edges, the shuffle, and two rules on a small state built from a blank one.

## Planted bugs

79 bugs were planted one at a time, each a small change of one rule. The official cases ran on every one of them outside the proved arithmetic, the unit tests on every bug in undo and on every bug the cases let through.

| planted in | bugs | caught by the official cases | caught otherwise | caught by nothing at first |
|---|---|---|---|---|
| the epoch (`epoch.rs`, `math`, `registry.rs`, builder payments) | 30 | 26 | | 4 |
| operations and the block (`operations.rs`, `block.rs`, `gloas.rs`, `registry.rs`) | 31 | 29 | | 2 |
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

- `python3 -I tools/consensus/run.py cases FOLDER|ARCHIVE.tar.gz... [--fork fulu|gloas] [--preset mainnet|minimal] [--only RUNNER[/HANDLER]] [--case TEXT] [--threads N] [--show N]`: runs the cases of an unpacked release (`tests/PRESET/FORK/...`) or reads the release's archive itself, without unpacking it to disk. Prints for each handler how many ran, passed, failed and are not covered, the cases of other forks as not run, and exits with 1 on any failure.
- `python3 -I tools/consensus/run.py replay FOLDER [--signatures on|off|both] [--threads N] [--blocks N] [--no-undo] [--profile]`: `FOLDER` holds `state-SLOT.ssz` and `block-SLOT.ssz` files. Prints the time of a block (p50, p99, max), of the first block of an epoch, of the slots over an epoch boundary, and the memory. `--profile` gives the time of each step of a block and of a boundary.
- The tool is built with overflow checks.

## The Beacon API

`consensus ... --api-port PORT` opens the standard HTTP API of a beacon node on 127.0.0.1, and `--beacon-listen` does so in an Ethereum node with `--consensus full`. It answers from the start of the process: what does not depend on the chain at once, the rest with 503 until the node has a head. Answers have the form, the status codes and, where a client could depend on them, the words of Lighthouse; `tools/beacon/api_compare.py` asks both nodes the same questions and lists every difference. Code: `tools/node/beacon_door.rs` (server), `beacon_view.rs` (what the chain shows), `beacon_routes.rs`, `beacon_states.rs`, `beacon_blobs.rs`, `beacon_pool.rs`, `beacon_events.rs`, and `crates/beaconjson`.

How a question is answered:

- The chain thread publishes an immutable picture at every change of head, justified or finalized checkpoint: the head, the blocks from the head back to the finalized one, the checkpoints, and the committees, sync committees and proposers of the epochs around the head. Questions about the node, the configuration, headers, blocks, envelopes, committees and roots are answered from the picture and the block store by the thread of the connection. They never reach the chain thread.
- Questions about the state go to the chain thread as jobs. It works on them only when no block, column or vote waits, in slices of 1 ms, and copies raw columns; the thread of the connection makes the text. A job waits while the state is not at rest on the head (after two thirds of the last slot of an epoch the state has been moved over the boundary until the first block of the next epoch) and gives up after 10 s with 503. `I beacon_api state_work` in the log gives the slices of the last minute and the longest.
- JSON is written from SSZ bytes by `crates/beaconjson`, which follows the schema with the field names of consensus-specs, and read back into SSZ for what is posted. With `Accept: application/octet-stream` the stored bytes go out as they are, with `Eth-Consensus-Version`. The whole state of the head is sent in pieces; a state kept on disk is sent from its file and one that was built from its bytes in memory, both with their length.
- Limits: 512 connections, 16 KiB of request head, 64 headers, 8 MiB of body, 20 s for a request to arrive, 30 s idle, 20 s for a write to make progress. Before the server closes a connection it has refused or was asked to close, it reads what the client is still sending (16 MiB and 5 s at most, until half a second of silence), so that the client can finish and read the answer. An event stream has a queue of 1,024 events and a reader that lets it fill loses the connection; 256 readers at most.

What is served:

| group | routes |
|---|---|
| node | `version` (v1 and v2), `identity`, `peers`, `peers/{id}`, `peer_count`, `syncing`, `health` |
| config | `spec`, `fork_schedule`, `deposit_contract` |
| beacon | `genesis`; `headers`, `headers/{id}`; `blocks/{id}` (v2), `blocks/{id}/root`, `blocks/{id}/attestations` (v2); `blobs/{id}`, `blob_sidecars/{id}`; `execution_payload_envelopes/{id}` |
| states | `root`, `fork`, `finality_checkpoints`, `validators` (GET and POST), `validators/{id}`, `validator_balances` (GET and POST), `validator_identities`, `committees`, `sync_committees`, `randao`, `pending_deposits`, `pending_partial_withdrawals`, `pending_consolidations`, `proposer_lookahead`, `builder_pending_payments`, `builder_pending_withdrawals`, `ptc` |
| pool | GET and POST of `attestations` (v2), `attester_slashings` (v2), `proposer_slashings`, `voluntary_exits`, `bls_to_execution_changes`, `payload_attestations` |
| debug | `beacon/states/{id}` (v2), `beacon/heads` (v2), `beacon/data_column_sidecars/{id}` |
| events | `head`, `block`, `block_gossip`, `finalized_checkpoint`, `chain_reorg`, `data_column_sidecar`, `execution_payload_available`; the other topics of the specification are accepted and stay silent |

For which slots:

- Blocks, headers and payload envelopes: from the block after the checkpoint the node started from. The checkpoint's own block is not stored. An id is `head`, `finalized`, `justified`, `genesis`, a slot or a root; a block that is not kept is 404 and the message says from which slot on blocks are kept.
- The state: that of the head, under every id that names it. Of finalized states one in 16 epochs is kept on disk (`state-SLOT.state`), and an id that names such a slot is answered from the file. Any other state, `finalized` and `justified` among them, is built again: the newest kept state before the slot is read, the stored blocks of the canonical chain up to the slot are applied to it without their signatures and with their state roots checked, and the empty slots at the end are passed. This is done for the connection by a thread of its own at the lowest priority, with a state of its own (`tools/node/beacon_replay.rs`), so the chain thread is not asked and goes first where the two meet on a processor. At most 512 blocks are applied, one state is built at a time, and the last one built is held for three minutes for the questions that follow about the same slot. On mainnet a state is 341 MB: building one takes about 1 GB of memory at its peak (the kept state decoded and the answer), 0.5 GB stay while the answer is held, and 509 blocks took 7 s. A question waits for its turn and for the build 30 s in all (503 after that), and the build ends when the client has closed the connection. A slot more than 512 blocks after the nearest kept state, or before the first kept state, is 404. `debug/beacon/states/finalized` gives the newest kept state at or before the finalized checkpoint when the checkpoint's own state cannot be built.
- `states/{id}/root` and `fork`: every slot since the checkpoint.
- `committees`: the previous, the current and the next epoch of the state, also of a kept one or one built from stored blocks (read once, then held for a while). `sync_committees`: the current and the next period of that state. `randao`: the epochs the head's state holds. `ptc`: the slots of the state's window.
- Column sidecars: the columns of the node's own custody. Blobs take half of the columns of a block, and the node keeps fewer. An Ethereum node takes them from its blob store or asks peers (404 when the slot has no such block on the chain, 503 when nobody has them in time); `consensus` alone answers 500 with the number of columns kept. `blob_sidecars` answers so everywhere for a block with blobs.
- The pool: the node holds no pool of its own, so the GET lists are empty. What is posted is judged by the rules of its gossip topic (`crates/gossiprules`) and published when they accept it. Accepted or known already is 200; refused is 400 with the index of each refused item.
- Without an execution client `execution_optimistic` is true and `health` is 206.

Not served: everything under `/eth/v1/validator`, POST of blocks, payload envelopes and bids, sync committee messages, and `debug/fork_choice` (501 with the reason). `debug/beacon/heads` lists the head only. Rewards and the light client routes are 404.

Checked:

- `python3 -I tools/beacon/api_compare.py OURS THEIRS [--rate N] [--only TEXT] [--standalone] [--whole] [--state] [--show N]`: pins both nodes to one head, asks every route with every kind of id (head, finalized, justified, genesis, slot, root, missed slot, future slot, nonsense) as JSON and as SSZ, and compares status, headers and bodies. A difference is `different` unless it is one of the named kinds the tool explains (no execution client, not kept, own facts, words of a refusal, columns of another custody). `--state` compares the whole state of the head byte for byte.
- `crates/beaconjson/src/tests.rs`: real blocks and envelopes against the JSON of a reference node, every number width, round trips, damaged bytes, wrong text, limits of lists and bits; query strings against Python's parser.
- What a client sends is read by code that is proved never to panic: `http` (the request), `beaconapi` (path and query, the table of routes, ids of blocks, states and validators, the head of a reply), `json` and `beaconjson` (bodies, query values, JSON from SSZ and back). `crates/beaconapi/src/tests.rs` holds the table of routes a second time as patterns and compares the two over seven million paths.
- Fuzz targets `beacon-api-request` and `beacon-api-json` (docs/FUZZING.md).
- `tools/beacon/spec_table.py` writes the table of `config/spec` from reference answers.
