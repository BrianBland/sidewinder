# NET

Machine-oriented. Live networking state of `clnet` (libp2p CL) and `elnet` (devp2p EL). Ethereum's own beacon chain, which uses the same `clnet` swarm, is in [BEACON.md](BEACON.md). Measured 2026-12-18 from a NATed host (outbound only), rustc stand-in release builds.

## Protocols implemented

| Layer | Protocol | Notes |
|---|---|---|
| CL discovery | discv5 (stock id), ENR key `opstack` (varint chain id, varint version 0) | shared DHT across OP-stack chains; filter by chain id |
| CL transport | TCP, multistream-select, `/noise` XX with libp2p secp256k1 identity, `/yamux/1.0.0` | |
| CL streams | `/meshsub/1.1.0` (fallback 1.0.0), `/ipfs/id/1.0.0` (dial + serve), `/ipfs/ping/1.0.0` (serve) | IDONTWANT decoded and ignored, never sent; the beacon node offers `/meshsub/1.2.0`, sends it and honours it ([BEACON.md](BEACON.md)) |
| CL gossip | topic `/optimism/<chain>/3/blocks` (V4 envelope), snappy, op-stack message id, StrictNoSign | signature recovered against the unsafe block signer per block |
| EL discovery | discv5 with protocol id `basev0`, fork id under ENR key `opel` | bootnodes UDP 9200 |
| EL wire | RLPx, eth/68 + eth/69: Status, GetBlockHeaders, GetBlockBodies; answers GetReceipts but does not ask for receipts | backfill only |
| EL discovery, Ethereum | discv5 (stock id) and discv4 on one UDP port, fork id under ENR key `eth` | `elnet::Config::mainnet`, `sepolia`, `hoodi`; a node is dialed only when its record names our fork |
| EL wire, Ethereum | eth/69 to eth/71 with snap/1 and snap/2 on one connection; the requests of a sync engine are relayed (`Node::request`, `take_replies`); `elnet::tail` asks for the last headers, bodies and receipts, eth/70 partial receipts included | [SNAPSYNC.md](SNAPSYNC.md); Base's configs offer none of this |
| EL wire, Ethereum, answering | every request of eth/69 to eth/71 and of snap/1 and snap/2 is answered from the node's files under budgets; transactions are announced, fetched and sent whole (`elnet::fetch`); the messages of eth/72 are read and written but eth/72 is not offered | below |

Not implemented: `/opstack/req/payload_by_number/<chain>/0` (see below), identify push, outbound ping, inbound reachability (NAT), elnet tip-follow, IDONTWANT send on Base's gossip.

## Chains

| | Base mainnet | Base Sepolia |
|---|---|---|
| chain id | 8453 | 84532 |
| CL topic | `/optimism/8453/3/blocks` | `/optimism/84532/3/blocks` |
| unsafe block signer | `0xAf6E19BE0F9cE7f8afd49a1824851023A8249e8a` | `0xb830b99c95Ea32300039624Cb567d324D4b1D83C` |
| CL bootnodes | `clnet::bootnodes::BASE_MAINNET` (5) | `clnet::bootnodes::BASE_SEPOLIA` (2) |
| EL bootnodes | base/base chain config `MAINNET` (read by `tools/elnet/run.py`) | same file, `SEPOLIA` |
| EL fork id at tip | `169d85a3/0` | `c6757f44/0` (computed locally, equals every live peer status) |
| configs | `clnet::Config::base_mainnet`, `elnet::Config::base_mainnet` | `clnet::Config::base_sepolia`, `elnet::Config::base_sepolia` |

Source of the Sepolia signer, bootnodes and fork times: base/base `crates/common/chains/src/config.rs` (`const SEPOLIA`). EL time forks exclude Delta and the Pectra blob schedule (neither changes the EL fork id).

## Parameters

- gossipsub (`gossipsub::Config::OP_STACK`, equal to base/base `default_config_builder`): D 8, Dlo 6, Dhi 12, Dout 2, Dlazy 6, gossip factor 25 %, heartbeat 500 ms, history 12/3, seen TTL 120 s, prune backoff 60 s, max transmit 10 MiB, penalty threshold 10.
- clnet dialing: target 30, max 40, 8 concurrent dials, dial timeout 8 s, handshake timeout 15 s, redial backoff 120 s doubling to 1 h, `full_redial_ms` 45 s flat when a peer accepts then sends yamux GoAway(normal) within `stable_connection_ms` (30 s), random lookup every 2 s below target (60 s at target).
- elnet: target 16 peers, max 25, 16 dials, status wait 1.5 s, ping 15 s, retry 20 s x attempts, but a node that has no peer left dials one that worked before every 20 s, even if it had put it aside; a banned peer stays away; scheduler: 64 bodies per request, 4 in flight per peer, 8 s request timeout, 3 failures then drop the peer, window 8192. Blocks are handed on in order, so one slow answer holds up all behind it: when bodies or headers take more than twice the usual time (at least 200 ms), the fastest other peer is asked for them too, for at most 8 requests at once. The first answer counts, and the slow peer is not punished. Many peers have pruned old blocks. While blocks are fetched that a peer does not have, it does not count towards the target, and all but 4 such peers give up their place when all places are taken.

## Answering peers (Ethereum)

`elnet::serve::Desk` decides, `tools/node/serve.rs` builds the answers on threads of its own, `tools/node/tx_gossip.rs` moves transactions between peers and a pool.

- Admission, per request: 4 in flight per peer, 256 in all, at most 4 MiB of answers waiting for a peer that is slow to read, at most 64 MiB for all peers together (an answer not yet built counts as 2 MiB). Once half of the 64 MiB are taken only a peer that nothing waits for gets another answer, so slow peers do not shut out the others. Token buckets per peer and for the node, each four seconds deep: bytes (`--serve-mbit` for the node, a quarter of it and at least 256 KiB/s for a peer), disk reads (4,000/s a peer, 16,000/s the node) and processor time (250 ms/s a peer, 800 ms/s for each of `--serve-threads`). A bucket is charged with what the answer did cost, after it.
- A request that arrives while a limit is reached waits at the node, up to 16 a peer, and is taken in its order when the limit allows. A peer's own buckets count only while another peer has requests waiting too, so a single peer may use all of the node's budget and four greedy ones get a quarter each. An empty answer would be wrong here: a peer asks again at once, and in snap it means that the state is not kept.
- Refused are only a request beyond the 16 or the 256 KiB that wait (less with more than 128 peers: all together at most 32 MiB) and one of more than 128 KiB: with the empty answer of the request's kind and its request id, no thread, no read, a frame of a few bytes. More than 512 of those in ten seconds: `DropReason::Flood`. A request whose id cannot be read ends the connection at once. A peer dropped for either, or for a frame that breaks the protocol after the handshake, is kept away for an hour: its node key is not dialed and not accepted. After a flood its address is kept away as well. After a fault it is not, since honest nodes may share an address with a faulty one.
- A peer that does not read: with output waiting for 2 s its socket is no longer read, so it cannot ask; after 30 s `DropReason::Stalled`. What waits for it is bounded by the limits above. These 96 MiB are part of the memory that the node counts before it starts (`I memory_mb`, `peers`).
- Memory for what arrives: all peers together may hold 192 MiB of unfinished frames; beyond that the one that holds most is dropped (`Config.most_input`, on Base as well). A frame is at most 16 MiB, and a compressed message that claims more than 22 times its own size is refused before anything is allocated (`rlpx::p2p::MOST_GROWTH`; snappy cannot do better than 21).
- The block has priority: the threads that answer run at nice 15, and each asks before every read whether a block is being executed and waits if so (`Worker::read`); the node raises that mark around every block it executes (`chain::judge`). Answers are compressed on those threads, not on the thread that owns the sockets.
- An answer is at most 2 MiB before compression (the request's own limit if lower), 1,024 headers, 1,024 hashes. `GetReceipts` of eth/70 cuts inside a block and sets `lastBlockIncomplete`; eth/69 sends whole blocks only. Stored bytes go out as stored: a body, a receipt and an access list are not decoded on the way, only framed.
- Transactions. A hash is asked of one peer at a time (`Fetcher`): of the first that announced it, and of the next announcer only when that one answered without it, was 5 s late or left. At most 256 hashes or 128 KiB a request and one request a peer; 4,096 announced hashes are remembered a peer, 32,768 in all, 4 announcers a hash. Three late answers, or a transaction whose type or size is not what was announced (8 bytes of slack), and the peer is dropped. A transaction goes whole to the square root of the peers and as a hash to the rest; a blob transaction or one over 4,096 bytes is only announced, and is served with its blobs and proofs when asked for. What a peer already has is remembered in a ring of 16,384 marks a peer.
- eth/72 (EIP-8070, cells instead of whole blobs): `ethwire` reads and writes its announcement with the cell mask, `GetCells` and `Cells`; the node does not offer the version, because the fetching side, which must sample and rebuild blobs from cells, is not built. On Hoodi Geth 1.17 and Nethermind 2.3 offered eth/72 and agreed on eth/71 with this node; the other clients offered eth/71 at most (below).
- `GetTrieNodes` gets the empty answer at once, without a thread. snap/2 took the message out, but peers that agreed on snap/2 still sent it (below), and an empty answer costs them less than a request that times out. Nobody who syncs by ranges and access lists needs it; a client that heals a trie node by node gets nothing from this node.

## Why CL peers are scarce

- base/base caps established connections at 30 (`DEFAULT_MAX_ESTABLISHED_CONNECTIONS`), enforced by libp2p `connection_limits` after the handshake. A full peer completes noise + yamux, then sends GoAway(normal). Measured: local base v1.7.0 node at `connected 30 / maxPeerCount 30` drops a sidewinder dial 0 s after establishment; in a 300 s mainnet run 75 of 79 established closes arrived under 1 s, every one `RemoteGoAway`.
- No close was caused by scoring, PRUNE or missing protocols: 0 rejected messages, 0 penalties; PRUNE seen 3 times in 300 s (backoff 60 s) and the connection stays up. Peers that have a slot keep us indefinitely.
- The CL DHT is shared by all OP-stack chains, so candidates are few: about 90 mainnet candidates after 5 min, 11 Sepolia candidates after 13 min.
- The host is behind NAT (discv5 PONG reports the external address; no TCP port is forwarded), so no inbound. `--listen-port` advertises `ip`/`tcp`/`udp` in the ENR when a forward exists.
- Fix applied: full peers are retried every 45 s without exponential backoff, so freed slots are taken as peers churn. Effect: p50 peers 3 over 300 s with the old backoff; 8 at p50 and 19 at the end of the 31 min soak below.

## payload_by_number

Not implemented. base/base removed the legacy req/resp sync: `crates/consensus/service/tests/actors/network/p2p.rs` asserts no protocol starting with `/opstack/req/payload_by_number/` is advertised, and its `Behaviour` holds only gate, connection limits, ping, gossipsub, identify. Gossip gaps are filled from the EL side (`elnet` GetBlockHeaders/Bodies), which is the planned node wiring.

## Tools

- `tools/clnet/run.py [--chain 84532] --seconds N --log F`: build driver, follow gossip, sample cross-check.
- `tools/clnet/soak.py --log F [--rpc URL] [--deadline T]`: tails the driver log, compares every block (hash, tx count, timestamp, parent) against a public RPC in batches of 10 per second, then prints gaps, parent linkage, latency percentiles and peer counts.
- `tools/elnet/run.py [--sepolia] --count N`: backfill N blocks below the RPC head, verify every hash and tx count against the RPC.

## Measured

Latency is receipt wall time minus (header timestamp x 1000 + BaseTime millis); blocks are sealed about 150 ms early, so negative values are expected.

| Run | Result |
|---|---|
| clnet mainnet soak, 1860 s, `run.py --seconds 1860` + `soak.py` | 9305 blocks 72292079..72301383, expected 9305 at 200 ms, 0 missing, 0 duplicates, 0 rejected signatures, parent-linked 9304/9304; latency ms p50 -121, p90 -92, p99 -7, max 1408; peers min 2, p10 4, p50 8, max 19; mesh p50 6; first reached 8 peers at 535 s, 59 of 265 later 5 s samples below 8 (min 6); peers by time 125 s:4, 606 s:8, 1207 s:10, 1447 s:14, 1807 s:17; 5752 connections established (3.1/s), 5733 closed by immediate GoAway(normal), 57 gossip-ready peers (54 `base`, 2 `base-node-peering/0.0.0`, 1 `node/0.1`), all `/meshsub/1.1.0`; 9305/9305 blocks equal `https://mainnet.base.org` (hash, tx count, timestamp, parent) |
| clnet mainnet, interrupted run, 766 s | 3687 of 3832 blocks; 144 missing in the first 100 s with 2 peers and mesh 1, 1 missing afterwards; 8 peers at 325 s |
| clnet mainnet baseline before `full_redial_ms`, 300 s | 1494 of 1494 blocks, peers p50 3, max 4 |
| clnet mainnet A/B dial budget, 2026-12-18, 295 s each | before: 449 dials, peers mostly 2, 1248 gossip accepted; after (backoff + 1/s budget + hysteresis): 232 dials, peers mostly 1, 1457 accepted; both 24/24 sampled hashes equal public RPC. Most peers were full that day. |
| clnet Base Sepolia, 1700 s, `run.py --chain 84532` | 0 peers until about 440 s (every candidate full), then 2-3 peers (agent `base`); 6355 blocks 73636767..73643121, 0 missing, parent-linked 6354/6354, 0 rejected; latency ms p50 -161, p99 -150, max 150; 24/24 sampled hashes equal `https://sepolia.base.org`; 12 candidates found in the shared DHT |
| elnet mainnet backfill, `run.py --count 100000` | 100000 blocks 71890673..71990672 in 83.4 s (1322 blocks/s steady, 35 MB/s payload), 18 peers, 25 handshakes; 100000/100000 hashes and tx counts equal the reference node's; 7 ready peers dropped mid-run (4 too-many-peers, 3 requested), 8 request timeouts, 4 empty receipt replies, all re-assigned |
| elnet Base Sepolia backfill, `run.py --sepolia --count 6000` | 6000 blocks 73624723..73630722 in 4.1 s (2144 blocks/s steady), 9 handshakes, 0 fork id mismatches, 4 ready peers dropped mid-run (too many peers); 6000/6000 hashes and tx counts equal `https://sepolia.base.org` |
| Answering peers, every answer checked, `python3 -I tools/node/peers_test.py` | State, through `snap::range::Verifier`: whole walks of 32,406 accounts and of one storage of 150,000 slots, at the head and at older blocks, 1,920 answers of 1,920 proved; random origins, limits and sizes, empty ranges, the last range, key zero: 9,104 asked, 9,102 proved (2.88 M leaves), 2 empty. 488 answers proved once more by `serve_verify.py`, which shares no code with the node: 220 account ranges, 196 storage ranges, 60 header answers, 6 of bodies, 5 of receipts, 1 of codes. Blocks: 10,304 answers equal to what was stored, 9 of them receipts cut inside a block. Twelve changes of the head between two blocks with 445 requests meanwhile: 421 proved, 24 empty (4 named the abandoned block's state, 20 found the store changed in each of six tries), the abandoned block's state never served |
| Two of our nodes on one machine, no other peer, `sync_check` | The first makes a block of 200 transactions about five times a second over 100,000 accounts and one storage of 300,000 slots and answers at 16 Mbit/s; the second snap syncs from it. The first is killed after 6 to 25 s (five times with -9, twice with -15) and started again: 7 runs of 7 ended at a proved state root under the first node's header, in 37 to 74 s; no request refused, no peer dropped |
| Transactions between four nodes and one that lies, `tx_check` | 323 transactions reach every node, and what was only announced is asked for once (46 hashes by two nodes); 373 of 373 fetched by a node that joins late with three announcers each; a node whose transactions differ from its announcements is dropped by all 3 peers, one that sends a blob transaction whole by its peer, none of theirs taken |
| Block times with greedy peers, alone on the machine, a block of 200 transactions and a pause of 30 ms | alone 441 blocks, median 12.8 ms, p99 21.1 ms; with four peers that ask for state as fast as it is answered (2.02 GB in 35 s from one thread, `--serve-mbit 1000`) 481 blocks, 10.1 ms, 16.0 ms; alone again 475 blocks, 9.7 ms, 15.3 ms. The times fall during the run; the peers add nothing that shows beside that |
| Building answers, one thread, warm pages | account ranges of 2 MiB: 61 MB/s (47 MB/s when each is proved before it leaves), framed as snappy literals at 16 to 19 GB/s, compressed at 0.77 GB/s for 7% less; bodies: read at 3.1 GB/s, literals at 15.8 GB/s, compressed at 1.3 GB/s for 32% less |
| Hoodi, 2026-12-25, behind NAT (outgoing connections only), 40 peer slots, three windows of about half an hour | Answering, 1,808 s: 23 peers at the start, 25 at the end (11 Geth, 5 ethrex, 4 Nimbus, 3 reth, 1 Erigon, 1 of a builder), 20 of them for more than 1,500 s. Answering, after a new start, 1,880 s: 14 to 18 peers, 9 for more than 1,500 s. Not answering (no RPC service, so every answer empty), 1,825 s: 15 to 24 peers, 9 for more than 1,500 s. Asked in the two answering windows: headers 4, bodies 4, access lists 1, codes 11, trie nodes 17; 2.3 MB sent. Nothing shows that answering changes who keeps the node: other nodes ask an unknown peer for little. About 750 sessions ended in each window, almost all within a second: a crawler (over 600), reth nodes that are full, and one client whose first compressed message claims more than 22 times its size (41 to 45 times a window, before the hour's ban applied to peers that dial again; once an hour with it). The same afternoon, each from a new start: the node as it was before it answered peers held 5, 7, 11, 14, 18, 19 peers after 5, 10, 15, 20, 25, 29 minutes, this one 6, 11, 11, 14, 15, 17, with one faulting session in the half hour and no request from a peer. Two versions in between held fewer: 9 after half an hour when the address of the faulting client was kept away too, 14 when a peer that had left was dialed again later than before. Geth 1.17.11 and 1.17.12, Nethermind 2.3.0 and the crawler offered eth/72; Nimbus 0.4.5, ethrex 33 to 35, reth, Erigon 3.9 and 3.10 and Besu eth/71 |

## Open problems

- Inbound: needs a forwarded TCP port; untested on a reachable host.
- Start-up window: with 2-4 peers in the first minutes a mesh of 1 can lose blocks; the node must fill gaps over elnet.
- Sepolia CL: few candidates and all capped at 30, so the first peer can take minutes.
- elnet: `start_backfill(first, last, anchor)` holds one slot per block and links headers back from a known hash. Long gaps are walked first: `start_walk(first, last, anchor)` fetches headers from the top down and keeps one hash per segment, then `start_walked` fills blocks between those marks, with slots only for a window ahead of the block being handed out; the window shrinks when more than 512 MB waits. `walk_ahead` does the same walk while blocks of the stretch before are still being fetched. `start_vote(number)` asks every peer for its hash at a height and counts address ranges. Which of them the node uses, and how it leaves an invented chain, is in FAULTS.md.
- elnet: a deposit receipt from before Canyon carries its nonce on the wire but not in the receipts root (`chain::put_bloomed_receipt`).
- elnet: backfill only; no tip-follow (eth/69 BlockRangeUpdate is not consumed), no per-peer throughput ranking beyond timeout plus 3 failures.
- Full peers are redialed every 45 s, which is about 3 dials/s against 160 candidates; add jitter and slow down once at 8+ peers.
