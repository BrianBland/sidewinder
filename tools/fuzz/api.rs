use std::sync::OnceLock;

use beacon::config::MAINNET_PRESET;
use beacon::schema::TypeId;
use beacon::types::Types;
use beacon::Fork;
use beaconjson::{names, query, Plan};
use fuzz_engine::Digest;

const LIMITS: http::Limits = http::Limits { max_head_bytes: 16 * 1024, max_headers: 64, max_body_bytes: 8 << 20 };

pub const WORDS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b" HTTP/1.1\r\n",
    b"\r\n\r\n",
    b"Accept: application/octet-stream",
    b"application/json",
    b";q=0.",
    b"Content-Length: ",
    b"/eth/v1/beacon/states/head/validators?id=",
    b"%2C",
    b"&status=",
    b"indices=",
    b"0x",
    b"\"slot\":\"",
    b"\"signature\":\"0x",
    b"{\"message\":{",
    b"[{",
    b"}]",
    b"\"aggregation_bits\":\"0x",
];

fn contains_word(text: &[u8], word: &[u8]) -> bool {
    text.windows(word.len()).any(|window| window.eq_ignore_ascii_case(word))
}

fn escaped(text: &[u8], out: &mut Vec<u8>) {
    for byte in text {
        out.extend_from_slice(format!("%{byte:02x}").as_bytes());
    }
}

fn asked(digest: &mut Digest, data: &[u8], request: &http::Request) {
    assert!(request.total_len <= data.len());
    let target = request.target.of(data);
    let (path, text) = match target.iter().position(|byte| *byte == b'?') {
        Some(at) => (&target[..at], &target[at + 1..]),
        None => (target, &[][..]),
    };
    digest.bytes(path);
    let ask = beaconapi::Ask::of(data, request);
    assert!(ask.path == path && ask.query == text && ask.body.len() <= data.len());
    digest.bytes(format!("{:?}", beaconapi::route::route(path)).as_bytes());
    for segment in path.split(|byte| *byte == b'/') {
        digest.bytes(format!("{:?} {:?} {:?}", beaconapi::ids::place(segment), beaconapi::ids::validator_id(segment), beaconapi::ids::status_mask(segment)).as_bytes());
        if let Some(root) = query::root_of(segment) {
            let mut shown = Vec::new();
            beaconjson::text::put_hex(&mut shown, &root);
            assert!(shown.eq_ignore_ascii_case(segment));
            digest.bytes(&root);
        }
    }
    match query::pairs(text) {
        Some(pairs) => {
            assert!(pairs.len() <= query::MOST_PAIRS);
            assert!(pairs.iter().map(|(name, value)| name.len() + value.len()).sum::<usize>() <= text.len());
            let mut again = Vec::new();
            for (name, value) in &pairs {
                escaped(name, &mut again);
                again.push(b'=');
                escaped(value, &mut again);
                again.push(b'&');
                digest.bytes(name);
                digest.bytes(value);
            }
            assert_eq!(query::pairs(&again).as_ref(), Some(&pairs));
            for (name, bound) in [(&b"id"[..], 1u64 << 40), (b"indices", 128)] {
                match query::numbers(text, name, bound) {
                    Some(Some(list)) => {
                        assert!(list.iter().all(|number| *number < bound) && list.len() <= text.len());
                        assert!(pairs.iter().any(|(held, _)| held == name));
                        digest.word(list.iter().fold(list.len() as u64, |sum, number| sum.wrapping_mul(31).wrapping_add(*number)));
                    }
                    Some(None) => assert!(pairs.iter().all(|(held, _)| held != name)),
                    None => digest.word(3),
                }
            }
        }
        None => {
            assert!(query::numbers(text, b"id", u64::MAX).is_none());
            digest.word(2);
        }
    }
    if let Some(accept) = request.headers.value(data, b"accept") {
        let bytes = query::wants_bytes(accept);
        assert!(!bytes || contains_word(accept, query::BYTES));
        let mut more = accept.to_vec();
        more.extend_from_slice(b",text/plain;q=1");
        assert_eq!(query::wants_bytes(&more), bytes);
        digest.word(bytes as u64);
    }
    digest.bytes(request.body.of(data));
}

pub fn requests(input: &[u8]) -> u64 {
    let Some((kind, data)) = input.split_first() else { return 0 };
    let mut digest = Digest::new();
    let whole = http::parse_request(data, &LIMITS);
    let cut = (data.len() * (*kind as usize) / 255).min(data.len());
    match (&whole, http::parse_request(&data[..cut], &LIMITS)) {
        (Ok(Some(request)), Ok(Some(early))) => assert_eq!(request.total_len, early.total_len),
        (Ok(Some(request)), Ok(None)) => assert!(cut < request.total_len),
        (Ok(Some(_)), Err(_)) => panic!("a request that is fine as a whole was refused when cut short"),
        (Ok(None), early) => assert!(matches!(early, Ok(None))),
        (Err(_), early) => assert!(!matches!(early, Ok(Some(_)))),
    }
    match whole {
        Ok(Some(request)) => {
            let exact = http::parse_request(&data[..request.total_len], &LIMITS);
            assert!(matches!(exact, Ok(Some(ref again)) if again.total_len == request.total_len));
            asked(&mut digest, data, &request);
        }
        Ok(None) => {
            assert!(data.len() <= LIMITS.max_head_bytes + LIMITS.max_body_bytes);
            digest.word(1);
        }
        Err(_) => digest.word(2),
    }
    digest.finish()
}

fn get(path: &str, more: &str) -> Vec<u8> {
    format!("\u{80}GET {path} HTTP/1.1\r\nHost: a\r\n{more}\r\n").into_bytes()
}

pub fn request_seeds() -> Vec<Vec<u8>> {
    let root = "0x".to_string() + &"5a".repeat(32);
    let body = "{\"ids\":[\"1\",\"2\"],\"statuses\":[\"active_ongoing\"]}";
    vec![
        get("/eth/v1/node/version", ""),
        get("/eth/v2/beacon/blocks/head", "Accept: application/octet-stream;q=0.9,application/json;q=0.4\r\n"),
        get(&format!("/eth/v1/beacon/headers?slot=5&parent_root={root}"), "Accept: */*\r\n"),
        get(&format!("/eth/v1/beacon/states/{root}/validators?id=1,2,3&id=7&status=active%2Cexited"), ""),
        get("/eth/v1/debug/beacon/data_column_sidecars/finalized?indices=0,127", "Accept: Application/Octet-Stream\r\n"),
        get("/eth/v1/events?topics=head,block&topics=finalized_checkpoint", "Accept: text/event-stream\r\n"),
        get("/eth/v1/beacon/states/head/randao?epoch=18446744073709551615&x=%zz+", ""),
        format!("\u{40}POST /eth/v1/beacon/states/head/validators HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}GET / HTTP/1.1\r\n\r\n", body.len()).into_bytes(),
    ]
}

struct Table {
    types: Types,
    plan: Plan,
    ids: Vec<TypeId>,
}

fn tables() -> &'static Vec<Table> {
    static TABLES: OnceLock<Vec<Table>> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut out = Vec::new();
        for fork in [Fork::Fulu, Fork::Gloas] {
            let types = Types::new(MAINNET_PRESET, fork);
            let forms = if fork == Fork::Gloas { names::GLOAS } else { names::FULU };
            let mut plan = Plan::new();
            let mut ids = Vec::new();
            for (id, name) in [(types.signed_block, "SignedBeaconBlock"), (Some(types.column_sidecar), "DataColumnSidecar"), (types.signed_envelope, "SignedExecutionPayloadEnvelope")] {
                if let Some(id) = id {
                    assert!(plan.cover(&types.schema, id, name, forms));
                    ids.push(id);
                }
            }
            out.push(Table { types, plan, ids });
        }
        out
    })
}

fn back(table: &Table, id: TypeId, text: &[u8]) -> Option<Result<Vec<u8>, beaconjson::Fault>> {
    let document = json::Document::parse(text).ok()?;
    let mut out = Vec::new();
    Some(beaconjson::read(&table.plan, id, &document.root(), &mut out).map(|()| out))
}

pub fn json_forms(input: &[u8]) -> u64 {
    let Some((kind, text)) = input.split_first() else { return 0 };
    let table = &tables()[(*kind & 1) as usize];
    let id = table.ids[(*kind >> 1) as usize % table.ids.len()];
    let mut digest = Digest::new();
    match back(table, id, text) {
        None => digest.word(1),
        Some(Err(_)) => digest.word(2),
        Some(Ok(ssz)) => {
            assert_eq!(crate::beacon::canonical_encode(&table.types.schema, id, &ssz).as_deref(), Some(ssz.as_slice()), "bytes made from JSON are not sound SSZ");
            let mut written = Vec::new();
            assert!(beaconjson::write(&table.plan, id, &ssz, &mut written), "bytes made from JSON cannot be written as JSON");
            assert!(written.len() <= text.len() * 2 + 64);
            assert_eq!(back(table, id, &written), Some(Ok(ssz.clone())));
            digest.bytes(&ssz);
        }
    }
    digest.finish()
}

pub fn json_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (at, table) in tables().iter().enumerate() {
        for (which, id) in table.ids.iter().enumerate() {
            for (items, fill) in [(0usize, 0u8), (1, 1), (2, 0x5a)] {
                let ssz = crate::beacon::sample_ssz(&table.types.schema, *id, items, fill);
                let mut text = vec![(at | which << 1) as u8];
                if beaconjson::write(&table.plan, *id, &ssz, &mut text) {
                    seeds.push(text);
                }
            }
        }
    }
    assert!(seeds.len() >= 8);
    seeds
}
