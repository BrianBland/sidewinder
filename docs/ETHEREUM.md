# ETHEREUM

Machine-oriented. Executing blocks of Ethereum itself: crates `ethereum` (block rules, both executors) and `bal` (block access lists). Prague and later; earlier blocks are refused as `UnsupportedFork`.

## A block, step by step
1. `EthBlock::decode` borrows the block's bytes. `check_header` checks everything that follows from the parent and the time: number, gas limit, base fee, excess blob gas (with the reserve price from Osaka), which fields a fork has. `check_body` checks both roots and the size.
2. From Amsterdam `read_list` compares the hash of the access list with the header, then `Bal::parse` checks order, ranges and size.
3. `execute_block` runs the block and compares gas used, blob gas, receipts root, bloom, requests hash and the hash of the list with the header.
4. The state root is not looked at here. Whoever calls feeds the changes to `rootd`: from the list as soon as it is parsed (`Bal::changes`), without a list from `EthOutput.state`.

## Three ways to run a block
- **Listed** (`listed.rs`), when the caller has the access list. A block of n transactions is n + 2 units: the calls before the transactions, every transaction, and withdrawals with the calls after them. Unit i runs over `Bal::at(i, base)`: the state before the block with every change of the list before i. No unit waits for another; the longest gas limit goes first.
  `execute_block_served` is the same over a store whose reads take time: the caller serves the reads (`sched::Parked`), the workers run units. `foretell` asks for every account and slot the list names before the first unit starts.
- **Scheduled** (`scheduled.rs`), for blocks before Amsterdam: `sched` with the frame of an Ethereum block around it.
- **Serial** (`serial.rs`): one unit after the other over an overlay. It also builds the list. It is the reference for the other two, and what runs an Amsterdam block whose list is missing.

## Why a list cannot lie
- Unit i is compared with the list exactly: every write of the unit is in the list at index i with that value, and the list has no other change at index i (`Audit::writes` counts them).
- Suppose the list is wrong and i is the first index where it is. All units before i were compared and equal the serial run, so unit i saw the right state, so it wrote what the serial run writes, so the comparison at i fails.
- Accounts and slots that are only read are marked as units touch them. One that a unit touches and the list lacks fails at once; one that nobody touched fails at the end (`Audit::complete`).
- A state that only a lying list can produce (a balance beyond 2^256, for example) is an error of the unit, never a panic.
- Gas: a running sum of both dimensions stops the block as soon as it passes the header's gas used. Inclusion rules (gas left in the block, blobs) are checked afterwards over prefix sums, in order.
- `BlockError::is_verdict` separates "the block is invalid" from "the state could not be read". When one unit reports each, the verdict wins.

## The runner
```
python3 -I tools/ethblocks/run.py --fixtures DIR            every blockchain test from the last Prague block on
python3 -I tools/ethblocks/run.py --fixtures DIR --lies 1   and every valid list changed in 24 ways, plus the list of another block
python3 -I tools/ethblocks/run.py --every 8 --from 3        one eighth of the files, for running parts side by side
python3 -I tools/ethblocks/run.py --speed 3                 synthetic blocks of 200 M gas, listed against scheduled
python3 -I tools/ethblocks/run.py --networks DIR            the built-in networks against their genesis files
```
Every block runs all three ways that apply; each must give the fixture's verdict and, when valid, its state root. The counts are by network, kind of block and way.
