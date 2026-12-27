use crate::ask::Ask;
use crate::ids::place;
use crate::ids::status_mask;
use crate::ids::validator_id;
use crate::ids::Place;
use crate::ids::ValidatorId;
use crate::ids::STATUSES;
use crate::reply;
use crate::route::route;
use crate::route::BlockPart;
use crate::route::Route;
use crate::route::StatePart;

fn by_patterns<'a>(path: &'a [u8]) -> Route<'a> {
    let parts: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
    if parts.len() < 4 || !parts[0].is_empty() || parts[1] != b"eth" {
        return Route::Unknown;
    }
    let version = parts[2];
    match (version, parts[3], &parts[4..]) {
        (_, b"node", [what]) => Route::Node { version, what },
        (b"v1", b"node", [b"peers", id]) => Route::Peer(id),
        (b"v1", b"events", []) => Route::Events,
        (b"v1" | b"v2", b"beacon", [b"pool", what]) => Route::Pool { version, what },
        (b"v1", b"config", [what]) => Route::Config(what),
        (b"v1", b"beacon", [b"genesis"]) => Route::Genesis,
        (b"v1", b"beacon", [b"headers"]) => Route::Headers,
        (b"v1", b"beacon", [b"headers", id]) => Route::Block(id, BlockPart::Header),
        (b"v1", b"beacon", [b"blocks", id, b"root"]) => Route::Block(id, BlockPart::Root),
        (b"v2", b"beacon", [b"blocks", id, b"attestations"]) => Route::Block(id, BlockPart::Attestations),
        (b"v2", b"beacon", [b"blocks", id]) => Route::Block(id, BlockPart::Whole),
        (b"v1" | b"v2", b"beacon", [b"blocks" | b"blinded_blocks"]) => Route::Blocks,
        (b"v1", b"beacon", [b"states", id, rest @ ..]) => Route::State(
            id,
            match rest {
                [b"root"] => StatePart::Root,
                [b"fork"] => StatePart::Fork,
                [b"finality_checkpoints"] => StatePart::FinalityCheckpoints,
                [b"validators"] => StatePart::Validators,
                [b"validators", one] => StatePart::Validator(one),
                [b"validator_balances"] => StatePart::ValidatorBalances,
                [b"validator_identities"] => StatePart::ValidatorIdentities,
                [b"committees"] => StatePart::Committees,
                [b"sync_committees"] => StatePart::SyncCommittees,
                [b"randao"] => StatePart::Randao,
                [b"pending_deposits"] => StatePart::PendingDeposits,
                [b"pending_partial_withdrawals"] => StatePart::PendingPartialWithdrawals,
                [b"pending_consolidations"] => StatePart::PendingConsolidations,
                [b"proposer_lookahead"] => StatePart::ProposerLookahead,
                [b"builder_pending_payments"] => StatePart::BuilderPendingPayments,
                [b"builder_pending_withdrawals"] => StatePart::BuilderPendingWithdrawals,
                [b"ptc"] => StatePart::Ptc,
                _ => StatePart::Unknown,
            },
        ),
        (b"v1", b"beacon", [b"blobs", id]) => Route::Blobs(id),
        (b"v1", b"beacon", [b"blob_sidecars", id]) => Route::BlobSidecars(id),
        (b"v1", b"beacon", [b"execution_payload_envelopes", id]) => Route::Envelope(id),
        (b"v1", b"beacon", [b"execution_payload_envelopes" | b"execution_payload_bids"]) => Route::Payloads,
        (b"v1", b"debug", [b"beacon", b"data_column_sidecars", id]) => Route::ColumnSidecars(id),
        (b"v2", b"debug", [b"beacon", b"heads"]) => Route::Heads,
        (b"v2", b"debug", [b"beacon", b"states", id]) => Route::DebugState(id),
        (b"v1" | b"v2", b"debug", [b"fork_choice"]) => Route::ForkChoice,
        (_, b"validator", _) => Route::Validator,
        _ => Route::Unknown,
    }
}

const WORDS: [&str; 44] = [
    "", "eth", "v1", "v2", "v3", "node", "peers", "events", "beacon", "pool", "config", "genesis", "headers", "blocks", "blinded_blocks",
    "root", "attestations", "states", "fork", "finality_checkpoints", "validators", "validator_balances", "validator_identities",
    "committees", "sync_committees", "randao", "pending_deposits", "pending_partial_withdrawals", "pending_consolidations",
    "proposer_lookahead", "builder_pending_payments", "builder_pending_withdrawals", "ptc", "blobs", "blob_sidecars",
    "execution_payload_envelopes", "execution_payload_bids", "debug", "data_column_sidecars", "heads", "fork_choice", "validator",
    "head", "7",
];
const FEW: [&str; 12] = ["", "beacon", "blocks", "root", "attestations", "states", "validators", "ptc", "data_column_sidecars", "heads", "head", "x"];

fn walk(path: &mut String, words: &[&str], depth: usize, seen: &mut usize) {
    assert_eq!(route(path.as_bytes()), by_patterns(path.as_bytes()), "{path}");
    *seen += 1;
    if depth == 0 {
        return;
    }
    for word in words {
        let length = path.len();
        path.push('/');
        path.push_str(word);
        walk(path, words, depth - 1, seen);
        path.truncate(length);
    }
}

#[test]
fn a_path_leads_where_the_table_of_routes_says() {
    let mut seen = 0;
    for version in ["v1", "v2", "v3", ""] {
        for group in ["node", "events", "beacon", "config", "debug", "validator", "other"] {
            let mut path = format!("/eth/{version}/{group}");
            walk(&mut path, &WORDS, 2, &mut seen);
            walk(&mut path, &FEW, 5, &mut seen);
        }
    }
    assert!(seen > 7_000_000, "{seen}");
    for path in ["", "/", "eth/v1/beacon/genesis", "//eth/v1/beacon/genesis", "/eth/v1", "/eth/v1/", "/ETH/v1/beacon/genesis", "/eth/v1/beacon/genesis/"] {
        assert_eq!(route(path.as_bytes()), by_patterns(path.as_bytes()), "{path}");
        assert!(route(path.as_bytes()) == Route::Unknown, "{path}");
    }
}

#[test]
fn each_route_of_the_api_is_found_with_its_ids() {
    let cases: [(&str, Route); 26] = [
        ("/eth/v1/node/version", Route::Node { version: b"v1", what: b"version" }),
        ("/eth/v2/node/version", Route::Node { version: b"v2", what: b"version" }),
        ("/eth/v1/node/peers/16Uiu2", Route::Peer(b"16Uiu2")),
        ("/eth/v1/events", Route::Events),
        ("/eth/v2/beacon/pool/attestations", Route::Pool { version: b"v2", what: b"attestations" }),
        ("/eth/v1/config/spec", Route::Config(b"spec")),
        ("/eth/v1/beacon/genesis", Route::Genesis),
        ("/eth/v1/beacon/headers", Route::Headers),
        ("/eth/v1/beacon/headers/head", Route::Block(b"head", BlockPart::Header)),
        ("/eth/v1/beacon/blocks/12/root", Route::Block(b"12", BlockPart::Root)),
        ("/eth/v2/beacon/blocks/0xab/attestations", Route::Block(b"0xab", BlockPart::Attestations)),
        ("/eth/v2/beacon/blocks/finalized", Route::Block(b"finalized", BlockPart::Whole)),
        ("/eth/v1/beacon/blocks/finalized", Route::Unknown),
        ("/eth/v2/beacon/blinded_blocks", Route::Blocks),
        ("/eth/v1/beacon/states/head/root", Route::State(b"head", StatePart::Root)),
        ("/eth/v1/beacon/states/5/validators/0x93", Route::State(b"5", StatePart::Validator(b"0x93"))),
        ("/eth/v1/beacon/states/5/validators/1/2", Route::State(b"5", StatePart::Unknown)),
        ("/eth/v1/beacon/states/head", Route::State(b"head", StatePart::Unknown)),
        ("/eth/v1/beacon/blobs/head", Route::Blobs(b"head")),
        ("/eth/v1/beacon/blob_sidecars/head", Route::BlobSidecars(b"head")),
        ("/eth/v1/beacon/execution_payload_envelopes/head", Route::Envelope(b"head")),
        ("/eth/v1/beacon/execution_payload_bids", Route::Payloads),
        ("/eth/v1/debug/beacon/data_column_sidecars/head", Route::ColumnSidecars(b"head")),
        ("/eth/v2/debug/beacon/states/head", Route::DebugState(b"head")),
        ("/eth/v1/debug/fork_choice", Route::ForkChoice),
        ("/eth/v1/validator/duties/attester/1/2/3/4/5/6/7", Route::Validator),
    ];
    for (path, wanted) in cases {
        assert_eq!(route(path.as_bytes()), wanted, "{path}");
    }
}

#[test]
fn a_block_or_state_is_named_by_a_word_a_slot_or_a_root() {
    let root = format!("0x{}", "5a".repeat(32));
    assert_eq!(place(b"head"), Place::Head);
    assert_eq!(place(b"genesis"), Place::Genesis);
    assert_eq!(place(b"finalized"), Place::Finalized);
    assert_eq!(place(b"justified"), Place::Justified);
    assert_eq!(place(root.as_bytes()), Place::Root([0x5a; 32]));
    assert_eq!(place(b"0"), Place::Slot(0));
    assert_eq!(place(b"18446744073709551615"), Place::Slot(u64::MAX));
    for text in ["0x", "0x5a", &root[..65], &format!("{root}5a"), &format!("0x{}", "zz".repeat(32))] {
        assert_eq!(place(text.as_bytes()), Place::BadRoot, "{text}");
    }
    for text in ["", "Head", "head ", "+5", "-5", "5a", "18446744073709551616", "x5", " 5"] {
        assert_eq!(place(text.as_bytes()), Place::Bad, "{text}");
    }
}

#[test]
fn a_validator_is_named_by_its_index_or_its_public_key() {
    let key = format!("0x{}", "93".repeat(48));
    assert_eq!(validator_id(b"0"), Some(ValidatorId::Index(0)));
    assert_eq!(validator_id(b"2100000"), Some(ValidatorId::Index(2_100_000)));
    assert_eq!(validator_id(key.as_bytes()), Some(ValidatorId::Key([0x93; 48])));
    for text in ["", "+1", "1 ", "0x", &key[..97], &format!("{key}93"), &format!("0x{}", "g3".repeat(48)), "18446744073709551616", "active"] {
        assert_eq!(validator_id(text.as_bytes()), None, "{text}");
    }
}

#[test]
fn a_status_is_one_bit_and_a_group_is_the_bits_of_its_members() {
    let mut all: u16 = 0;
    for (at, name) in STATUSES.iter().enumerate() {
        assert_eq!(status_mask(name.as_bytes()), Some(1 << at));
        all |= 1 << at;
    }
    let mut grouped: u16 = 0;
    for group in ["pending", "active", "exited", "withdrawal"] {
        let mask = status_mask(group.as_bytes()).unwrap();
        for (at, name) in STATUSES.iter().enumerate() {
            assert_eq!(mask & (1 << at) != 0, name.starts_with(group), "{group} {name}");
        }
        grouped |= mask;
    }
    assert_eq!(grouped, all);
    for text in ["", "Active", "active_", "nonsense"] {
        assert_eq!(status_mask(text.as_bytes()), None, "{text}");
    }
}

#[test]
fn the_head_of_a_reply_says_its_length_or_that_pieces_follow() {
    let mut out = Vec::new();
    reply::begin(&mut out, 200, b"application/json");
    reply::header(&mut out, b"Eth-Consensus-Version", b"fulu");
    reply::finish(&mut out, Some(1234), true);
    assert_eq!(String::from_utf8(out).unwrap(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nEth-Consensus-Version: fulu\r\nContent-Length: 1234\r\n\r\n");
    let mut out = Vec::new();
    reply::begin(&mut out, 404, b"");
    reply::finish(&mut out, None, false);
    assert_eq!(String::from_utf8(out).unwrap(), "HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
}

#[test]
fn a_piece_goes_out_between_its_length_in_hex_and_a_line_end() {
    for length in [0usize, 1, 9, 10, 15, 16, 255, 256, 4095, 65536, 1 << 20] {
        let bytes = vec![b'a'; length];
        let mut out = b"before".to_vec();
        reply::frame(&mut out, &bytes);
        let mut wanted = format!("before{length:x}\r\n").into_bytes();
        wanted.extend_from_slice(&bytes);
        wanted.extend_from_slice(b"\r\n");
        assert!(out == wanted, "{length}");
    }
}

#[test]
fn a_request_is_split_into_path_query_and_what_its_headers_ask() {
    let text = b"POST /eth/v1/x?a=1&b=2?c HTTP/1.1\r\nAccept: application/octet-stream\r\ncontent-type: application/json\r\nEth-Consensus-Version: fulu\r\nContent-Length: 2\r\n\r\nhiGET";
    let request = http::parse_request(text, &http::DEFAULT_LIMITS).unwrap().unwrap();
    let ask = Ask::of(text, &request);
    assert!(ask.post && ask.path == b"/eth/v1/x" && ask.query == b"a=1&b=2?c" && ask.body == b"hi");
    assert!(ask.accept == Some(&b"application/octet-stream"[..]) && ask.kind == Some(&b"application/json"[..]) && ask.version == Some(&b"fulu"[..]));
    for (target, path, query) in [("/a", "/a", ""), ("/a?", "/a", ""), ("?x", "", "x"), ("/a/b?x=%3F", "/a/b", "x=%3F")] {
        let text = format!("GET {target} HTTP/1.1\r\n\r\n");
        let request = http::parse_request(text.as_bytes(), &http::DEFAULT_LIMITS).unwrap().unwrap();
        let ask = Ask::of(text.as_bytes(), &request);
        assert!(!ask.post && ask.path == path.as_bytes() && ask.query == query.as_bytes() && ask.body.is_empty(), "{target}");
        assert!(ask.accept.is_none() && ask.kind.is_none() && ask.version.is_none());
    }
}
