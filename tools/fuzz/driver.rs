mod api;
#[path = "../../crates/bal/src/vectors.rs"]
mod bal_vectors;
mod beacon;
mod beaconnode;
#[path = "../../crates/beacon/src/vectors.rs"]
mod beacon_vectors;
mod blocks;
mod building;
mod chain;
mod compiled;
mod eth;
mod gossip;
#[path = "../../crates/kzg/src/vectors.rs"]
mod kzg_vectors;
mod l1;
#[path = "../../crates/l1rpc/src/vectors.rs"]
mod l1_vectors;
mod network;
mod peers;
mod serve;
#[path = "../ethbuild/stage.rs"]
mod stage;
#[allow(dead_code)]
#[path = "../../crates/tls/src/vectors.rs"]
mod tls_vectors;
mod traces;
mod world;

use forge::{Compiled, Engine, Lent};
use fuzz_engine::{Meter, Shape, Target};

#[global_allocator]
static METER: Meter = Meter;

const MIB: usize = 1 << 20;

const fn bytes(name: &'static str, run: fn(&[u8]) -> u64, seeds: fn() -> Vec<Vec<u8>>) -> Target {
    Target { name, run, seeds, words: &[], shape: Shape::Bytes, max_len: 4096, peak_bytes: 16 * MIB, cpu_ms: 200 }
}

const fn items(name: &'static str, skip: usize, run: fn(&[u8]) -> u64, seeds: fn() -> Vec<Vec<u8>>) -> Target {
    Target { name, run, seeds, words: &[], shape: Shape::Rlp { skip }, max_len: 8192, peak_bytes: 16 * MIB, cpu_ms: 200 }
}

static TARGETS: &[Target] = &[
    items("rlp", 0, network::rlp_walk, network::rlp_seeds),
    items("ethwire", 1, network::ethwire_messages, network::ethwire_seeds),
    items("rlpx-peer", 1, network::rlpx_peer, network::ethwire_seeds),
    bytes("rlpx-auth", network::rlpx_auth, network::rlpx_auth_seeds),
    items("backfill", 1, network::backfill, network::backfill_seeds),
    items("discv4", 1, network::discv4_packets, network::discv4_seeds),
    bytes("discv5", network::discv5_packets, network::discv5_seeds),
    bytes("discv5-header", network::discv5_headers, network::discv5_header_seeds),
    items("discv5-message", 1, network::discv5_messages, network::discv5_message_seeds),
    items("enr", 0, network::enr_records, network::enr_seeds),
    bytes("addresses", network::addresses, network::address_seeds),
    bytes("libp2p-open", network::libp2p_open, network::libp2p_open_seeds),
    bytes("yamux", network::yamux_frames, network::yamux_seeds),
    bytes("gossip-rpc", network::gossip_rpc, network::gossip_rpc_seeds),
    Target { max_len: 65536, peak_bytes: 64 * MIB, ..bytes("gossip-block", network::gossip_block, network::gossip_block_seeds) },
    bytes("snappy", network::snappy_blocks, network::snappy_seeds),
    Target { max_len: 2048, peak_bytes: 8 * MIB, ..bytes("peer-requests", peers::peer_requests, peers::peer_request_seeds) },
    Target { max_len: 8192, peak_bytes: 8 * MIB, ..bytes("peer-transactions", peers::peer_transactions, peers::peer_transaction_seeds) },
    Target { max_len: 1536, peak_bytes: 16 * MIB, ..bytes("tx-fetcher", peers::tx_fetcher, peers::tx_fetcher_seeds) },
    Target { max_len: 1536, peak_bytes: 8 * MIB, ..bytes("peer-desk", peers::peer_desk, peers::peer_desk_seeds) },
    Target { max_len: 4096, peak_bytes: 8 * MIB, ..bytes("packed-frames", peers::packed_frames, peers::packed_seeds) },
    Target { words: serve::WORDS, ..bytes("http", serve::http_connection, serve::http_seeds) },
    Target { words: serve::WORDS, ..bytes("download", serve::downloads, serve::download_seeds) },
    bytes("tls", serve::tls_server, serve::tls_seeds),
    Target { words: serve::WORDS, ..bytes("ws-frame", serve::ws_frames, serve::ws_seeds) },
    Target { words: serve::WORDS, max_len: 16384, ..bytes("rpc-body", serve::rpc_body, serve::rpc_seeds) },
    Target { words: serve::WORDS, ..bytes("json", serve::json_document, serve::rpc_seeds) },
    bytes("jwt", serve::jwt_token, serve::jwt_seeds),
    Target { words: l1::WORDS, max_len: 65536, ..bytes("l1-reply", l1::replies, l1::reply_seeds) },
    items("transaction", 1, chain::transactions, chain::transaction_seeds),
    items("header", 0, chain::headers, chain::header_seeds),
    Target { peak_bytes: 128 * MIB, ..bytes("compression", chain::compression, chain::compression_seeds) },
    Target { peak_bytes: 128 * MIB, max_len: 16384, ..bytes("derive-frames", chain::derive_frames, chain::derive_seeds) },
    Target { max_len: 16384, ..bytes("history-record", chain::history_records, chain::history_seeds) },
    Target { max_len: 16384, ..bytes("state-history", chain::state_files, chain::state_file_seeds) },
    items("derive-batch", 1, chain::derive_batch, chain::batch_seeds),
    Target { max_len: 2048, cpu_ms: 2000, ..bytes("precompiles", chain::precompile_calls, chain::precompile_seeds) },
    Target { words: blocks::WORDS, peak_bytes: 512 * MIB, cpu_ms: 3000, ..bytes("evm", blocks::one_call, blocks::call_seeds) },
    Target { peak_bytes: 512 * MIB, cpu_ms: 3000, ..bytes("compiled", compiled::programs, compiled::program_seeds) },
    Target { words: blocks::WORDS, peak_bytes: 512 * MIB, cpu_ms: 3000, ..bytes("blocks", blocks::whole_blocks, blocks::block_seeds) },
    Target { words: blocks::WORDS, peak_bytes: 512 * MIB, cpu_ms: 3000, ..bytes("blocks-vault", blocks::shared_vault, blocks::vault_seeds) },
    Target { words: blocks::WORDS, peak_bytes: 512 * MIB, cpu_ms: 3000, ..bytes("transfers", blocks::token_transfers, blocks::transfer_seeds) },
    Target { words: blocks::WORDS, peak_bytes: 512 * MIB, cpu_ms: 3000, ..bytes("natives", blocks::native_calls, blocks::native_seeds) },
    Target { words: blocks::WORDS, peak_bytes: 128 * MIB, cpu_ms: 3000, ..bytes("traces", traces::hostile_code, traces::code_seeds) },
    Target { words: traces::WORDS, ..bytes("trace-options", traces::options, traces::option_seeds) },
    Target { max_len: 65536, peak_bytes: 64 * MIB, cpu_ms: 500, ..bytes("beacon-ssz", beacon::ssz_containers, beacon::ssz_seeds) },
    Target { max_len: 32768, peak_bytes: 64 * MIB, cpu_ms: 2000, ..bytes("light-client", beacon::light_client, beacon::light_client_seeds) },
    Target { max_len: 65536, peak_bytes: 32 * MIB, cpu_ms: 500, ..bytes("beacon-wire", beacon::beacon_wire, beacon::beacon_wire_seeds) },
    Target { max_len: 65536, peak_bytes: 128 * MIB, cpu_ms: 2500, ..bytes("columns", beacon::data_columns, beacon::column_seeds) },
    Target { words: api::WORDS, max_len: 8192, ..bytes("beacon-api-request", api::requests, api::request_seeds) },
    Target { words: api::WORDS, max_len: 131072, peak_bytes: 64 * MIB, cpu_ms: 500, ..bytes("beacon-api-json", api::json_forms, api::json_seeds) },
    Target { max_len: 8192, peak_bytes: 64 * MIB, cpu_ms: 500, ..bytes("gossip-rules", gossip::gossip_rules, gossip::gossip_rules_seeds) },
    Target { max_len: 16384, peak_bytes: 32 * MIB, cpu_ms: 500, ..bytes("beacon-requests", beaconnode::beacon_requests, beaconnode::beacon_request_seeds) },
    Target { max_len: 1024, peak_bytes: 64 * MIB, cpu_ms: 2000, ..bytes("range-sync", beaconnode::range_sync, beaconnode::range_sync_seeds) },
    Target { max_len: 32768, peak_bytes: 64 * MIB, cpu_ms: 500, ..items("access-list", 4, eth::access_list, eth::access_list_seeds) },
    Target { max_len: 32768, peak_bytes: 64 * MIB, cpu_ms: 500, ..items("ethereum-block", 1, eth::eth_block, eth::eth_block_seeds) },
    Target { words: world::WORDS, max_len: 8192, peak_bytes: 512 * MIB, cpu_ms: 3000, ..bytes("ethereum-blocks", eth::eth_blocks, eth::eth_blocks_seeds) },
    Target { peak_bytes: 64 * MIB, cpu_ms: 500, ..items("pool-transaction", 2, building::pool_transaction, building::pool_seeds) },
    Target { max_len: 64, peak_bytes: 64 * MIB, cpu_ms: 500, ..bytes("pool-sidecar", building::pool_sidecar, building::sidecar_seeds) },
    Target { max_len: 4096, peak_bytes: 64 * MIB, cpu_ms: 2000, ..bytes("pool-model", building::pool_model, building::pool_model_seeds) },
    Target { max_len: 64, peak_bytes: 1024 * MIB, cpu_ms: 6000, ..bytes("block-building", building::block_building, building::building_seeds) },
];

fn main() {
    fuzz_engine::start(TARGETS);
}
