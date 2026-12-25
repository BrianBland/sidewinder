# NET

Machine-oriented. Live networking state of `clnet` (libp2p CL) and `elnet` (devp2p EL). Ethereum's own beacon chain, which uses the same `clnet` swarm, is in [BEACON.md](BEACON.md). Measured 2026-12-18 from a NATed host (outbound only), rustc stand-in release builds.

## Protocols implemented

| Layer | Protocol | Notes |
|---|---|---|
| CL discovery | discv5 (stock id), ENR key `opstack` (varint chain id, varint version 0) | shared DHT across OP-stack chains; filter by chain id |
| CL transport | TCP, multistream-select, `/noise` XX with libp2p secp256k1 identity, `/yamux/1.0.0` | |
| CL streams | `/meshsub/1.1.0` (fallback 1.0.0), `/ipfs/id/1.0.0` (dial + serve), `/ipfs/ping/1.0.0` (serve) | IDONTWANT decoded and ignored, never sent |
| CL gossip | topic `/optimism/<chain>/3/blocks` (V4 envelope), snappy, op-stack message id, StrictNoSign | signature recovered against the unsafe block signer per block |
| EL discovery | discv5 with protocol id `basev0`, fork id under ENR key `opel` | bootnodes UDP 9200 |
| EL wire | RLPx, eth/68 + eth/69: Status, GetBlockHeaders, GetBlockBodies; answers GetReceipts but does not ask for receipts | backfill only |
| EL discovery, Ethereum | discv5 (stock id) and discv4 on one UDP port, fork id under ENR key `eth` | `elnet::Config::mainnet`, `sepolia`, `hoodi`; a node is dialed only when its record names our fork |
| EL wire, Ethereum | eth/69 to eth/71 with snap/1 and snap/2 on one connection; the requests of a sync engine are relayed (`Node::request`, `take_replies`); `elnet::tail` asks for the last headers, bodies and receipts, eth/70 partial receipts included | [SNAPSYNC.md](SNAPSYNC.md); Base's configs offer none of this |

Not implemented: `/opstack/req/payload_by_number/<chain>/0` (see below), identify push, outbound ping, inbound reachability (NAT), elnet tip-follow, IDONTWANT send.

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
- elnet: target 16 peers, max 25, 16 dials, status wait 1.5 s, ping 15 s, retry 20 s x attempts; scheduler: 64 bodies per request, 4 in flight per peer, 8 s request timeout, 3 failures then drop the peer, window 8192. Blocks are handed on in order, so one slow answer holds up all behind it: when bodies or headers take more than twice the usual time (at least 200 ms), the fastest other peer is asked for them too, for at most 8 requests at once. The first answer counts, and the slow peer is not punished. Many peers have pruned old blocks. While blocks are fetched that a peer does not have, it does not count towards the target, and all but 4 such peers give up their place when all places are taken.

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

## Open problems

- Inbound: needs a forwarded TCP port; untested on a reachable host.
- Start-up window: with 2-4 peers in the first minutes a mesh of 1 can lose blocks; the node must fill gaps over elnet.
- Sepolia CL: few candidates and all capped at 30, so the first peer can take minutes.
- elnet: `start_backfill(first, last, anchor)` holds one slot per block and links headers back from a known hash. Long gaps are walked first: `start_walk(first, last, anchor)` fetches headers from the top down and keeps one hash per segment, then `start_walked` fills blocks between those marks, with slots only for a window ahead of the block being handed out; the window shrinks when more than 512 MB waits. `walk_ahead` does the same walk while blocks of the stretch before are still being fetched. `start_vote(number)` asks every peer for its hash at a height and counts address ranges. Which of them the node uses, and how it leaves an invented chain, is in FAULTS.md.
- elnet: a deposit receipt from before Canyon carries its nonce on the wire but not in the receipts root (`chain::put_bloomed_receipt`).
- elnet: backfill only; no tip-follow (eth/69 BlockRangeUpdate is not consumed), no per-peer throughput ranking beyond timeout plus 3 failures.
- Full peers are redialed every 45 s, which is about 3 dials/s against 160 candidates; add jitter and slow down once at 8+ peers.
