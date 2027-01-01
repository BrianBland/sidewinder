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
| EL wire | RLPx, eth/69: Status, GetBlockHeaders, GetBlockBodies; what a peer asks gets an empty answer | the node reads the chain and answers for nothing it does not keep |
| EL discovery, Ethereum | discv5 (stock id) and discv4 on one UDP port (`discv4::Crawler` asks each node it proved for its record and for the nodes it knows; it keeps no buckets), fork id under ENR key `eth` | `elnet::Config::mainnet`, `sepolia`, `hoodi`; a node is dialed only when its record names our fork |
| EL wire, Ethereum | eth/69 to eth/71 with snap/2 on one connection; the requests of a sync engine are relayed (`Node::request`, `take_replies`) | [SNAPSYNC.md](SNAPSYNC.md); Base's configs offer eth/69 only |
| EL wire, Ethereum, answering | every request of eth/69 to eth/71 and of snap/2 is answered from the node's files under budgets; transactions are announced, fetched and sent whole (`elnet::fetch`) | below |

Not implemented: `/opstack/req/payload_by_number/<chain>/0` (see below), identify push, outbound ping, inbound reachability (NAT), IDONTWANT send on Base's gossip.

## Chains

| | Base mainnet | Base Sepolia |
|---|---|---|
| chain id | 8453 | 84532 |
| CL topic | `/optimism/8453/3/blocks` | `/optimism/84532/3/blocks` |
| unsafe block signer | `0xAf6E19BE0F9cE7f8afd49a1824851023A8249e8a` | `0xb830b99c95Ea32300039624Cb567d324D4b1D83C` |
| CL bootnodes | `clnet::bootnodes::BASE_MAINNET` (5) | `clnet::bootnodes::BASE_SEPOLIA` (2) |
| EL bootnodes | `fixtures/base-mainnet/bootnodes.txt` (base/base chain config `MAINNET`) | `fixtures/base-sepolia/bootnodes.txt` (the same file, `SEPOLIA`) |
| EL fork id at tip | `169d85a3/0` | `c6757f44/0` (computed locally, equals every live peer status) |
| configs | `clnet::Config::base_mainnet`, `elnet::Config::base_mainnet` | `clnet::Config::base_sepolia`, `elnet::Config::base_sepolia` |

Source of the Sepolia signer, bootnodes and fork times: base/base `crates/common/chains/src/config.rs` (`const SEPOLIA`). EL time forks exclude Delta and the Pectra blob schedule (neither changes the EL fork id).

## Parameters

- gossipsub (`gossipsub::Config::OP_STACK`, equal to base/base `default_config_builder`): D 8, Dlo 6, Dhi 12, Dout 2, Dlazy 6, gossip factor 25 %, heartbeat 500 ms, history 12/3, seen TTL 120 s, prune backoff 60 s, max transmit 10 MiB, penalty threshold 10.
- clnet dialing: target 30, max 40, 8 concurrent dials, dial timeout 8 s, handshake timeout 15 s, redial backoff 120 s doubling to 1 h, 45 s doubling to 15 min, with jitter, when a peer accepts then sends yamux GoAway(normal) within 30 s, and none of these peers is dialed while 12 are connected, until 8 are left, random lookup every 2 s below target (60 s at target).
- elnet: target 16 peers, max 25, 64 dials at once until half the target is there and then 16, an address never tried before one that did not answer, status wait 1.5 s, ping 15 s, retry 20 s x attempts, but a node that has no peer left dials one that worked before every 20 s, even if it had put it aside; a banned peer stays away. Many peers have pruned old blocks. While blocks are fetched that a peer does not have, it does not count towards the target, and all but 4 such peers give up their place when all places are taken.

## Fetching blocks

`elnet::blocks::BlockFetch` fetches a run of blocks that ends in a hash the caller trusts. Every use of the node goes through it: catching up and weighing a rival chain on Base, the gap to a confirmed head on Ethereum, L1's blocks for a Base node that reads L1, the last blocks of a snap sync.

- What is asked for beside headers: `Want::Bodies` (Base), `Want::Receipts` (L1, snap sync; eth/70's answers in parts are joined), `Want::AccessLists` (a node that follows Ethereum; from peers of eth/71).
- Where the run begins: `Floor::Count`, a number of blocks, or `Floor::Known`, the first block whose parent the caller has.
- Headers are walked first, from the end down, 1,024 at a time from one peer at a time, each checked against the hash the one above names. When more than 8,192 blocks are missing, the ranges further down are asked for by number from all peers at once, up to 256 ranges ahead. Such a range is checked in itself when it arrives, and counts only when the walk comes to it and its first hash is the one the header above names; otherwise it is asked for again by hash. So a peer on another chain costs time and nothing else. Nothing is handed out before the walk has met its beginning; if it does not, the end is `Fate::Apart`. Of a walk of more than 8,192 blocks only every 1,024th hash is kept, and the headers between are fetched again when their turn comes.
- Bodies, receipts and lists are then asked for within a window of 8,192 blocks. A peer has at most 4 requests in flight for bodies alone and 2 otherwise: 64 bodies a request (24 with receipts or lists), 16 receipts or lists. Each is compared with the root or hash in its header before it is kept. Once more than `Config.most_held` bytes wait, only the 32 blocks next in order are asked for.
- Blocks are handed on in order, so one slow answer holds up all behind it. What takes more than twice the usual time (at least 200 ms) is asked of another peer too, for at most 8 requests at once; the first answer counts, and the slow peer is not punished.
- A request is late after 8 s. A peer that is late or has nothing four times in a row, for blocks it says it has, loses its place; one whose answer is not what the header says is banned by its key, and by its address as well if it sent a header that does not hash to what was asked for.
- `reach` moves the end on while blocks are still coming.

## Answering peers (Ethereum)

`elnet::serve::Desk` decides, `tools/node/serve.rs` builds the answers on threads of its own, `tools/node/tx_gossip.rs` moves transactions between peers and a pool.

- Admission, per request: 4 in flight per peer, 256 in all, at most 4 MiB of answers waiting for a peer that is slow to read, at most 64 MiB for all peers together (an answer not yet built counts as 2 MiB). Once half of the 64 MiB are taken only a peer that nothing waits for gets another answer, so slow peers do not shut out the others. Token buckets per peer and for the node, each four seconds deep: bytes (`--serve-mbit` for the node, a quarter of it and at least 256 KiB/s for a peer), disk reads (4,000/s a peer, 16,000/s the node) and processor time (250 ms/s a peer, 800 ms/s for each of `--serve-threads`). A bucket is charged with what the answer did cost, after it.
- A request that arrives while a limit is reached waits at the node, up to 16 a peer, and is taken in its order when the limit allows. A peer's own buckets count only while another peer has requests waiting too, so a single peer may use all of the node's budget and four greedy ones get a quarter each. An empty answer would be wrong here: a peer asks again at once, and in snap it means that the state is not kept.
- Refused are only a request beyond the 16 or the 256 KiB that wait (less with more than 128 peers: all together at most 32 MiB) and one of more than 128 KiB: with the empty answer of the request's kind and its request id, no thread, no read, a frame of a few bytes. More than 512 of those in ten seconds: `DropReason::Flood`. A request whose id cannot be read ends the connection at once. A peer dropped for either, or for a frame that breaks the protocol after the handshake, is kept away for an hour: its node key is not dialed and not accepted. After a flood its address is kept away as well. After a fault it is not, since honest nodes may share an address with a faulty one.
- A peer that does not read: with output waiting for 2 s its socket is no longer read, so it cannot ask; after 30 s `DropReason::Stalled`. What waits for it is bounded by the limits above. These 96 MiB are part of the memory that the node counts before it starts (`I memory_mb`, `peers`).
- Memory for what arrives: all peers together may hold 192 MiB of unfinished frames; beyond that the one that holds most is dropped (on Base as well). A frame is at most 16 MiB, and a compressed message that claims more than 22 times its own size is refused before anything is allocated (`rlpx::p2p::MOST_GROWTH`; snappy cannot do better than 21).
- The block has priority: the threads that answer run at nice 15, and each asks before every read whether a block is being executed and waits if so (`Worker::read`); the node raises that mark around every block it executes (`chain::judge`). Answers are compressed on those threads, not on the thread that owns the sockets.
- An answer is at most 2 MiB before compression (the request's own limit if lower), 1,024 headers, 1,024 hashes. `GetReceipts` of eth/70 cuts inside a block and sets `lastBlockIncomplete`; eth/69 sends whole blocks only. Stored bytes go out as stored: a body, a receipt and an access list are not decoded on the way, only framed.
- Transactions. A hash is asked of one peer at a time (`Fetcher`): of the first that announced it, and of the next announcer only when that one answered without it, was 5 s late or left. At most 256 hashes or 128 KiB a request and one request a peer; 4,096 announced hashes are remembered a peer, 32,768 in all, 4 announcers a hash. Three late answers, or a transaction whose type or size is not what was announced (8 bytes of slack), and the peer is dropped. A transaction goes whole to the square root of the peers and as a hash to the rest; a blob transaction or one over 4,096 bytes is only announced, and is served with its blobs and proofs when asked for. What a peer already has is remembered in a ring of 16,384 marks a peer.
- `GetTrieNodes` gets the empty answer at once, without a thread. snap/2 took the message out, but peers that agreed on snap/2 still sent it (below), and an empty answer costs them less than a request that times out. Nobody who syncs by ranges and access lists needs it; a client that heals a trie node by node gets nothing from this node.

## Why CL peers are scarce

- base/base caps established connections at 30 (`DEFAULT_MAX_ESTABLISHED_CONNECTIONS`), enforced by libp2p `connection_limits` after the handshake. A full peer completes noise + yamux, then sends GoAway(normal). Measured: local base v1.7.0 node at `connected 30 / maxPeerCount 30` drops a sidewinder dial 0 s after establishment; in a 300 s mainnet run 75 of 79 established closes arrived under 1 s, every one `RemoteGoAway`.
- No close was caused by scoring, PRUNE or missing protocols: 0 rejected messages, 0 penalties; PRUNE seen 3 times in 300 s (backoff 60 s) and the connection stays up. Peers that have a slot keep us indefinitely.
- The CL DHT is shared by all OP-stack chains, so candidates are few: about 90 mainnet candidates after 5 min, 11 Sepolia candidates after 13 min.
- The host is behind NAT (discv5 PONG reports the external address; no TCP port is forwarded), so no inbound. `--listen-port` advertises `ip`/`tcp`/`udp` in the ENR when a forward exists.
- Fix applied: full peers are retried every 45 s without exponential backoff, so freed slots are taken as peers churn. Effect: p50 peers 3 over 300 s with the old backoff; 8 at p50 and 19 at the end of the 31 min soak below.

## payload_by_number

Not implemented. base/base removed the legacy req/resp sync: `crates/consensus/service/tests/actors/network/p2p.rs` asserts no protocol starting with `/opstack/req/payload_by_number/` is advertised, and its `Behaviour` holds only gate, connection limits, ping, gossipsub, identify. Gossip gaps are filled from the EL side (`elnet` GetBlockHeaders/Bodies), which is the planned node wiring.

## Measured

Latency is receipt wall time minus (header timestamp x 1000 + BaseTime millis); blocks are sealed about 150 ms early, so negative values are expected.

| Run | Result |
|---|---|
| Answering peers, every answer checked, `python3 -I tools/node/peers_test.py` | State, through `snap::range::Verifier`: whole walks of 32,406 accounts and of one storage of 150,000 slots, at the head and at older blocks, 1,920 answers of 1,920 proved; random origins, limits and sizes, empty ranges, the last range, key zero: 9,104 asked, 9,102 proved (2.88 M leaves), 2 empty. 488 answers proved once more by `serve_verify.py`, which shares no code with the node: 220 account ranges, 196 storage ranges, 60 header answers, 6 of bodies, 5 of receipts, 1 of codes. Blocks: 10,304 answers equal to what was stored, 9 of them receipts cut inside a block. Twelve changes of the head between two blocks with 445 requests meanwhile: 421 proved, 24 empty (4 named the abandoned block's state, 20 found the store changed in each of six tries), the abandoned block's state never served |
| Two of our nodes on one machine, no other peer, `sync_check` | The first makes a block of 200 transactions about five times a second over 100,000 accounts and one storage of 300,000 slots and answers at 16 Mbit/s; the second snap syncs from it. The first is killed after 6 to 25 s (five times with -9, twice with -15) and started again: 7 runs of 7 ended at a proved state root under the first node's header, in 37 to 74 s; no request refused, no peer dropped |
| Transactions between four nodes and one that lies, `tx_check` | 323 transactions reach every node, and what was only announced is asked for once (46 hashes by two nodes); 373 of 373 fetched by a node that joins late with three announcers each; a node whose transactions differ from its announcements is dropped by all 3 peers, one that sends a blob transaction whole by its peer, none of theirs taken |
| Building answers, one thread, warm pages | account ranges of 2 MiB: 61 MB/s (47 MB/s when each is proved before it leaves), framed as snappy literals at 16 to 19 GB/s, compressed at 0.77 GB/s for 7% less; bodies: read at 3.1 GB/s, literals at 15.8 GB/s, compressed at 1.3 GB/s for 32% less |
| Hoodi, 2026-12-25, behind NAT (outgoing connections only), 40 peer slots, three windows of about half an hour | Answering, 1,808 s: 23 peers at the start, 25 at the end (11 Geth, 5 ethrex, 4 Nimbus, 3 reth, 1 Erigon, 1 of a builder), 20 of them for more than 1,500 s. Answering, after a new start, 1,880 s: 14 to 18 peers, 9 for more than 1,500 s. Not answering (no RPC service, so every answer empty), 1,825 s: 15 to 24 peers, 9 for more than 1,500 s. Asked in the two answering windows: headers 4, bodies 4, access lists 1, codes 11, trie nodes 17; 2.3 MB sent. Nothing shows that answering changes who keeps the node: other nodes ask an unknown peer for little. About 750 sessions ended in each window, almost all within a second: a crawler (over 600), reth nodes that are full, and one client whose first compressed message claims more than 22 times its size (41 to 45 times a window, before the hour's ban applied to peers that dial again; once an hour with it). The same afternoon, each from a new start: the node as it was before it answered peers held 5, 7, 11, 14, 18, 19 peers after 5, 10, 15, 20, 25, 29 minutes, this one 6, 11, 11, 14, 15, 17, with one faulting session in the half hour and no request from a peer. Two versions in between held fewer: 9 after half an hour when the address of the faulting client was kept away too, 14 when a peer that had left was dialed again later than before. Geth 1.17.11 and 1.17.12, Nethermind 2.3.0 and the crawler offered eth/72; Nimbus 0.4.5, ethrex 33 to 35, reth, Erigon 3.9 and 3.10 and Besu eth/71 |

## Open problems

- Inbound: needs a forwarded TCP port; untested on a reachable host.
- Start-up window: with 2-4 peers in the first minutes a mesh of 1 can lose blocks; the node must fill gaps over elnet.
- Sepolia CL: few candidates and all capped at 30, so the first peer can take minutes.
- elnet: a deposit receipt from before Canyon carries its nonce on the wire but not in the receipts root.
