use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use txpool::Vetted;
use engine::EnvelopeVersion;
use payload::Payload;
use payload::Version;
use rpc::Chunk;
use rpc::Connection;
use rpc::Handler;
use rpc::Policy;
use rpc::Reply;
use rpc::Request;
use rpc::Scope;
use types::U256;

use crate::bell::Bell;
use crate::desk::Front;
use crate::link::link;
use crate::link::Inbox;
use crate::link::Job;
use crate::link::Outbox;
use crate::recovery::Admission;
use crate::recovery::Admitted;
use crate::recovery::Intake;
use crate::seal::render;
use crate::seal::Seal;
use crate::track::Claim;
use crate::track::Publisher;

const EXTRA: [u8; 17] = [1, 0, 0, 0, 250, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 9];

fn drawn(state: &mut u64, bound: u64) -> u64 {
    *state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
    let mixed = (*state ^ (*state >> 31)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (mixed ^ (mixed >> 32)) % bound
}

fn header_of(number: u64, gas_used: u64) -> types::Header<'static> {
    types::Header {
        parent_hash: [3u8; 32],
        ommers_hash: payload::EMPTY_OMMERS_HASH,
        beneficiary: [4u8; 20],
        state_root: keccak::keccak256(&gas_used.to_be_bytes()),
        transactions_root: [6u8; 32],
        receipts_root: keccak::keccak256(&number.to_be_bytes()),
        logs_bloom: [gas_used as u8; 256],
        difficulty: U256([0u64; 4]),
        number,
        gas_limit: 40_000_000,
        gas_used,
        timestamp: 1_766_000_000,
        extra_data: EXTRA.as_slice(),
        mix_hash: [8u8; 32],
        nonce: [0u8; 8],
        base_fee: Some(U256([7, 0, 0, 0])),
        withdrawals_root: Some([9u8; 32]),
        blob_gas_used: Some(gas_used / 3),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some([10u8; 32]),
        requests_hash: Some(payload::EMPTY_REQUESTS_HASH),
        block_access_list_hash: None,
        slot_number: None,
    }
}

fn joined(chunks: &[Chunk]) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::new();
    for chunk in chunks.iter() {
        bytes.extend_from_slice(chunk.bytes());
    }
    bytes
}

fn whole_envelope(version: EnvelopeVersion, number: u64, transactions: &[Vec<u8>]) -> Vec<u8> {
    let header = header_of(number, transactions.len() as u64);
    let hash = header.hash();
    let raws: Vec<&[u8]> = transactions.iter().map(|raw| raw.as_slice()).collect();
    let mut ssz: Vec<u8> = Vec::new();
    payload::encode_payload(Version::V4, &header, &hash, raws.as_slice(), &mut ssz).unwrap();
    let payload = Payload::decode(Version::V4, ssz.as_slice()).unwrap();
    let mut writer = json::Writer::new();
    let mut block_value = [0u8; 32];
    block_value[31] = transactions.len() as u8;
    engine::write_envelope(&mut writer, &engine::Envelope { version, payload, block_value, should_override_builder: false, parent_beacon_block_root: [10u8; 32], execution_requests: &[] });
    writer.into_bytes()
}

fn seal(number: u64, restart: bool, before: usize, transactions: &[Vec<u8>]) -> Seal {
    let header = header_of(number, transactions.len() as u64);
    let from = if restart { 0 } else { before };
    let added: Vec<&[u8]> = transactions[from..].iter().map(|raw| raw.as_slice()).collect();
    let mut block_value = [0u8; 32];
    block_value[31] = transactions.len() as u8;
    Seal::new(&header, header.hash(), block_value, restart, before, added.as_slice()).unwrap()
}

fn transaction(state: &mut u64) -> Vec<u8> {
    let length = 1 + drawn(state, 90) as usize;
    let mut raw: Vec<u8> = Vec::with_capacity(length);
    while raw.len() < length {
        raw.push(drawn(state, 256) as u8);
    }
    raw
}

fn quiet_publisher() -> Publisher {
    Publisher::new(Arc::new(Bell::new().unwrap()), Arc::new(|| {}))
}

fn stall(turns: u64) {
    let mut turn: u64 = 0;
    while turn < turns {
        std::hint::spin_loop();
        turn += 1;
    }
}

#[test]
fn seals_built_from_deltas_render_like_whole_payloads() {
    let mut state = 11u64;
    for round in 0..40u64 {
        let mut publisher = quiet_publisher();
        let mut transactions: Vec<Vec<u8>> = Vec::new();
        for step in 0..drawn(&mut state, 9) + 1 {
            let before = transactions.len();
            let restart = step > 0 && drawn(&mut state, 4) == 0;
            if restart {
                transactions.truncate(drawn(&mut state, before as u64 + 1) as usize);
            }
            for _ in 0..drawn(&mut state, 5) {
                transactions.push(transaction(&mut state));
            }
            assert!(publisher.publish(seal(round, restart, before, transactions.as_slice())));
        }
        match publisher.track().claim() {
            Claim::Served { seals, count: _ } => {
                for version in [EnvelopeVersion::V4, EnvelopeVersion::V5] {
                    assert!(joined(&render(version, seals.as_slice()).unwrap()) == whole_envelope(version, round, transactions.as_slice()));
                }
            }
            _ => assert!(false),
        }
    }
}

struct Contest {
    publisher: Option<Publisher>,
    history: Vec<Vec<Vec<u8>>>,
    accepted: usize,
}

#[test]
fn a_claim_and_the_publisher_agree_on_one_complete_seal() {
    let rounds: u64 = 6000;
    let turn = Arc::new(AtomicU64::new(0));
    let ready = Arc::new(AtomicU64::new(0));
    let (offer, offered) = std::sync::mpsc::channel::<Arc<crate::track::Track>>();
    let (verdict, verdicts) = std::sync::mpsc::channel::<(u32, Vec<u8>, bool)>();
    let claimant = {
        let turn = turn.clone();
        let ready = ready.clone();
        std::thread::spawn(move || {
            let mut state = 5u64;
            let mut round = 0u64;
            while let Ok(track) = offered.recv() {
                round += 1;
                ready.store(round, Ordering::Release);
                while turn.load(Ordering::Acquire) < round {
                    std::hint::spin_loop();
                }
                stall(drawn(&mut state, 6000));
                let mut waited = false;
                loop {
                    match track.claim() {
                        Claim::Served { seals, count } => {
                            verdict.send((count, joined(&render(EnvelopeVersion::V4, seals.as_slice()).unwrap()), waited)).unwrap();
                            break;
                        }
                        Claim::Waiting => {
                            waited = true;
                            std::thread::yield_now();
                        }
                        Claim::Failed => {
                            verdict.send((0, Vec::new(), waited)).unwrap();
                            break;
                        }
                    }
                }
            }
        })
    };
    let mut state = 17u64;
    let mut interior = 0u32;
    let mut parked = 0u32;
    for round in 1..=rounds {
        let mut contest = Contest { publisher: Some(quiet_publisher()), history: Vec::new(), accepted: 0 };
        let mut transactions: Vec<Vec<u8>> = Vec::new();
        for _ in 0..12 {
            for _ in 0..1 + drawn(&mut state, 3) {
                transactions.push(transaction(&mut state));
            }
            contest.history.push(transactions.clone());
        }
        let publisher = contest.publisher.as_mut().unwrap();
        offer.send(publisher.track().clone()).unwrap();
        while ready.load(Ordering::Acquire) < round {
            std::thread::yield_now();
        }
        turn.store(round, Ordering::Release);
        let mut before: usize = 0;
        let mut refused = false;
        for version in contest.history.iter() {
            let published = publisher.publish(seal(round, false, before, version.as_slice()));
            assert!(!(published && refused));
            if published {
                contest.accepted += 1;
                before = version.len();
            } else {
                refused = true;
            }
        }
        let (count, body, waited) = verdicts.recv().unwrap();
        assert!(count as usize == contest.accepted);
        assert!(publisher.track().closed() == Some(count));
        assert!(body == whole_envelope(EnvelopeVersion::V4, round, contest.history[count as usize - 1].as_slice()));
        assert!(!waited || count == 1);
        if waited {
            parked += 1;
        }
        if (count as usize) < contest.history.len() {
            interior += 1;
        }
        contest.publisher = None;
    }
    drop(offer);
    claimant.join().unwrap();
    assert!(interior > rounds as u32 / 10 && parked > 0);
}

#[test]
fn a_build_that_dies_releases_the_waiting_claim_and_keeps_published_seals() {
    let publisher = quiet_publisher();
    let track = publisher.track().clone();
    assert!(matches!(track.claim(), Claim::Waiting));
    drop(publisher);
    assert!(matches!(track.claim(), Claim::Failed));

    let mut publisher = quiet_publisher();
    let track = publisher.track().clone();
    let mut state = 3u64;
    let transactions = vec![transaction(&mut state)];
    assert!(publisher.publish(seal(1, false, 0, transactions.as_slice())));
    drop(publisher);
    match track.claim() {
        Claim::Served { seals, count } => {
            assert!(count == 1);
            assert!(joined(&render(EnvelopeVersion::V4, seals.as_slice()).unwrap()) == whole_envelope(EnvelopeVersion::V4, 1, transactions.as_slice()));
        }
        _ => assert!(false),
    }
}

#[test]
fn a_claim_that_gave_up_leaves_the_payload_open_and_a_served_one_rings_the_alarm_once() {
    let rung = Arc::new(AtomicU64::new(0));
    let alarm = {
        let rung = rung.clone();
        Arc::new(move || {
            let _ = rung.fetch_add(1, Ordering::AcqRel);
        })
    };
    let mut publisher = Publisher::new(Arc::new(Bell::new().unwrap()), alarm);
    let track = publisher.track().clone();
    let mut state = 5u64;
    let transactions = vec![transaction(&mut state), transaction(&mut state)];
    assert!(matches!(track.claim(), Claim::Waiting));
    assert!(track.withdraw());
    assert!(publisher.publish(seal(1, false, 0, &transactions[..1])));
    assert!(track.closed().is_none() && !track.withdraw());
    assert!(publisher.publish(seal(1, false, 1, transactions.as_slice())));
    assert!(rung.load(Ordering::Acquire) == 0);
    for _ in 0..2 {
        match track.claim() {
            Claim::Served { seals, count } => {
                assert!(count == 2);
                assert!(joined(&render(EnvelopeVersion::V4, seals.as_slice()).unwrap()) == whole_envelope(EnvelopeVersion::V4, 1, transactions.as_slice()));
            }
            _ => assert!(false),
        }
        assert!(rung.load(Ordering::Acquire) == 1);
    }

    let publisher = quiet_publisher();
    let track = publisher.track().clone();
    assert!(matches!(track.claim(), Claim::Waiting));
    let mut publisher = publisher;
    assert!(publisher.publish(seal(1, false, 0, transactions.as_slice())));
    assert!(!track.withdraw());
    assert!(matches!(track.claim(), Claim::Served { seals: _, count: 1 }));
}

struct Uneven;

impl Intake for Uneven {
    fn admit(&self, raws: &[&[u8]], hashes: &[[u8; 32]], known: &[Option<[u8; 20]>]) -> Vec<Admission> {
        let mut state = raws.len() as u64 + raws[0].len() as u64;
        std::thread::sleep(std::time::Duration::from_micros(drawn(&mut state, 400)));
        raws.iter()
            .zip(hashes.iter())
            .zip(known.iter())
            .map(|((raw, hash), sender)| {
                if raw[0] == 0xff {
                    return Err("rejected Malformed".to_string());
                }
                Ok(admitted(raw, hash, sender.unwrap_or_else(|| sender_of(raw))))
            })
            .collect()
    }
}

fn admitted(raw: &[u8], hash: &[u8; 32], sender: [u8; 20]) -> Admitted {
    let tx = Vetted { raw: raw.to_vec(), hash: *hash, sender, kind: types::TxType::Eip1559, nonce: raw.len() as u64, gas_limit: 21_000, least_gas: 21_000, fee: 1, tip: 1, blob_fee: 0, blobs: 0, cost: U256([1, 0, 0, 0]), leaf: None, authorities: Vec::new(), sidecar: None, size: 0, transfer: None };
    Admitted { tx: Arc::new(tx), sender_key: keccak::keccak256(&sender), target_key: None }
}

fn sender_of(raw: &[u8]) -> [u8; 20] {
    let mut sender = [0u8; 20];
    sender.copy_from_slice(&keccak::keccak256(raw)[0..20]);
    sender
}

struct Ledger {
    pool: Vec<[u8; 32]>,
    calls: u64,
    text: Vec<u8>,
}

impl Ledger {
    fn new() -> Ledger {
        Ledger { pool: Vec::new(), calls: 0, text: Vec::new() }
    }
}

impl Handler for Ledger {
    fn handle<'a>(&'a mut self, request: &Request) -> Reply<'a> {
        match request {
            Request::SendRawTransaction(raw) => {
                if raw[0] == 0xff {
                    return Reply::Error { code: -32000, message: b"rejected Malformed" };
                }
                let hash = keccak::keccak256(raw);
                self.pool.push(hash);
                Reply::TransactionHash(hash)
            }
            Request::BlockNumber => {
                self.calls += 1;
                let mut digest: Vec<u8> = Vec::new();
                for hash in self.pool.iter() {
                    digest.extend_from_slice(hash);
                }
                self.text = keccak::keccak256(digest.as_slice()).to_vec();
                Reply::Data(self.text.as_slice())
            }
            Request::GetPayload { version: _, id: _ } => Reply::Error { code: engine::UNKNOWN_PAYLOAD, message: engine::message_for(engine::UNKNOWN_PAYLOAD) },
            Request::ChainId => Reply::ChainId(8453),
            _ => Reply::Null,
        }
    }
}

fn policy() -> Policy {
    Policy::engine(None, http::DEFAULT_LIMITS)
}

fn request_of(body: &[u8]) -> Vec<u8> {
    let mut wire: Vec<u8> = Vec::new();
    http::write_request(&mut wire, b"POST", b"/", b"127.0.0.1", &[], body);
    wire
}

fn emptied(connection: &mut Connection, out: &mut Vec<u8>) {
    while !connection.pending().is_empty() {
        let count = connection.pending().len();
        out.extend_from_slice(connection.pending());
        connection.advance(count);
    }
}

fn exchange(desk: &mut Front<Uneven>, connection: &mut Connection, body: &[u8]) -> Vec<u8> {
    use rpc::Desk;
    connection.receive_for(desk, &policy(), 0, request_of(body).as_slice());
    let mut out: Vec<u8> = Vec::new();
    let began = std::time::Instant::now();
    loop {
        emptied(connection, &mut out);
        if !connection.awaiting() {
            return out;
        }
        assert!(began.elapsed().as_secs() < 20);
        let _ = desk.work();
        while let Some((client, reply)) = desk.settle() {
            assert!(client == connection.client());
            connection.fulfil(desk, &policy(), 0, reply);
        }
    }
}

fn hex_of(bytes: &[u8]) -> String {
    let mut text: Vec<u8> = Vec::new();
    hex::encode_prefixed(bytes, &mut text);
    String::from_utf8(text).unwrap()
}

fn random_call(state: &mut u64, sent: &mut Vec<Vec<u8>>, id: u64) -> String {
    match drawn(state, 12) {
        0 => format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"eth_blockNumber\",\"params\":[]}}", id),
        1 => format!("{{\"jsonrpc\":\"2.0\",\"id\":\"c{}\",\"method\":\"eth_chainId\"}}", id),
        2 => format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"engine_getPayloadV4\",\"params\":[\"0x0102030405060708\"]}}", id),
        3 => format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"eth_nonsense\",\"params\":[]}}", id),
        4 => "{\"jsonrpc\":\"2.0\",\"method\":\"eth_blockNumber\",\"params\":[]}".to_string(),
        5 => "{\"id\":7}".to_string(),
        _ => {
            let raw = if !sent.is_empty() && drawn(state, 5) == 0 { sent[drawn(state, sent.len() as u64) as usize].clone() } else { transaction(state) };
            sent.push(raw.clone());
            format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"eth_sendRawTransaction\",\"params\":[\"{}\"]}}", id, hex_of(raw.as_slice()))
        }
    }
}

fn answer_jobs(inbox: &mut Inbox, outbox: &mut Outbox, ledger: &mut Ledger) {
    while let Some(node) = inbox.next() {
        match node.value() {
            Some(Job::Transaction { admitted: found, client, part }) => {
                let raw = found.tx.raw.as_slice();
                assert!(found.tx.hash == keccak::keccak256(raw) && found.tx.sender == sender_of(raw) && found.sender_key == keccak::keccak256(&found.tx.sender));
                ledger.pool.push(found.tx.hash);
                outbox.verdict(*client, *part, found.tx.hash, None);
            }
            Some(Job::Call { client, part, id, silent, request, roll: _ }) => {
                let body = rpc::render_reply(id.as_slice(), *silent, &ledger.handle(request));
                outbox.answer(*client, *part, body);
            }
            _ => {}
        }
    }
    outbox.flush();
}

#[test]
fn deferred_replies_match_the_same_requests_handled_in_line() {
    let (ends, mut inbox, mut outbox) = link(Arc::new(|| {})).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let engine = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut ledger = Ledger::new();
            while !stop.load(Ordering::Acquire) {
                inbox.wait(1);
                answer_jobs(&mut inbox, &mut outbox, &mut ledger);
            }
            (ledger.pool.len(), ledger.calls)
        })
    };
    let mut desk = Front::new(ends, Uneven, 3);
    let mut connection = Connection::numbered(41);
    let mut reference = Ledger::new();
    let mut state = 23u64;
    let mut sent: Vec<Vec<u8>> = Vec::new();
    for round in 0..400u64 {
        let body = if drawn(&mut state, 3) == 0 {
            random_call(&mut state, &mut sent, round)
        } else {
            let mut calls: Vec<String> = Vec::new();
            for index in 0..1 + drawn(&mut state, 70) {
                calls.push(random_call(&mut state, &mut sent, round * 100 + index));
            }
            format!("[{}]", calls.join(","))
        };
        let mut expected = Connection::new();
        expected.receive_for(&mut rpc::Direct { handler: &mut reference }, &policy(), 0, request_of(body.as_bytes()).as_slice());
        let mut wanted: Vec<u8> = Vec::new();
        emptied(&mut expected, &mut wanted);
        assert!(exchange(&mut desk, &mut connection, body.as_bytes()) == wanted);
    }
    stop.store(true, Ordering::Release);
    let (pooled, calls) = engine.join().unwrap();
    assert!(pooled == reference.pool.len() && pooled > 1000);
    assert!(calls == reference.calls && calls > 100);
}

#[test]
fn get_payload_is_served_while_the_engine_is_stuck_and_after_it_is_gone() {
    let (ends, inbox, mut outbox) = link(Arc::new(|| {})).unwrap();
    let mut desk = Front::new(ends, Uneven, 1);
    let mut control = Connection::numbered(1);
    let ask = b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"engine_getPayloadV4\",\"params\":[\"0x0102030405060708\"]}";
    let mut state = 29u64;
    let transactions = vec![transaction(&mut state), transaction(&mut state)];
    let mut publisher = outbox.open([1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(publisher.publish(seal(5, false, 0, transactions.as_slice())));

    let mut blocked = Connection::numbered(2);
    blocked.receive_for(&mut desk, &policy(), 0, request_of(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\",\"params\":[]}").as_slice());
    use rpc::Desk;
    let _ = desk.work();
    assert!(blocked.awaiting());

    let mut result: Vec<u8> = b"{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":".to_vec();
    result.extend_from_slice(whole_envelope(EnvelopeVersion::V4, 5, transactions.as_slice()).as_slice());
    result.push(b'}');
    let body_of = |wire: &[u8]| {
        let response = http::parse_response(wire, &http::DEFAULT_LIMITS).unwrap().unwrap();
        response.body.of(wire).to_vec()
    };
    assert!(body_of(exchange(&mut desk, &mut control, ask).as_slice()) == result);
    let mut more = transactions.clone();
    more.push(transaction(&mut state));
    assert!(!publisher.publish(seal(5, false, 2, more.as_slice())));

    drop(outbox);
    let _ = desk.work();
    assert!(desk.halted());
    let mut released: Vec<u8> = Vec::new();
    while let Some((client, reply)) = desk.settle() {
        assert!(client == 2);
        blocked.fulfil(&mut desk, &policy(), 0, reply);
    }
    emptied(&mut blocked, &mut released);
    assert!(body_of(released.as_slice()) == b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"engine stopped\"}}");
    assert!(body_of(exchange(&mut desk, &mut control, ask).as_slice()) == result);
    let unknown = b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"engine_getPayloadV4\",\"params\":[\"0x1111111111111111\"]}";
    assert!(body_of(exchange(&mut desk, &mut control, unknown).as_slice()) == b"{\"jsonrpc\":\"2.0\",\"id\":9,\"error\":{\"code\":-32000,\"message\":\"engine stopped\"}}");
    drop(inbox);
}

#[test]
fn a_call_is_waiting_until_the_engine_takes_it_and_transactions_never_count() {
    let (mut ends, mut inbox, _outbox) = link(Arc::new(|| {})).unwrap();
    let asked = inbox.asked();
    ends.jobs.push(Job::Transaction { admitted: admitted(&[1], &[1u8; 32], [2u8; 20]), client: 1, part: 0 });
    assert!(!asked.waiting());
    ends.call(Job::Call { client: 1, part: 0, id: Vec::new(), silent: false, request: Request::ChainId, roll: None });
    assert!(asked.waiting());
    assert!(inbox.next().is_some());
    assert!(asked.waiting());
    assert!(inbox.next().is_some());
    assert!(!asked.waiting());
}

struct Short;

impl Intake for Short {
    fn admit(&self, _raws: &[&[u8]], _hashes: &[[u8; 32]], _known: &[Option<[u8; 20]>]) -> Vec<Admission> {
        Vec::new()
    }
}

#[test]
fn a_short_list_from_the_intake_and_a_part_out_of_range_are_refused_and_do_not_crash() {
    use rpc::Desk;
    let (ends, mut inbox, mut outbox) = link(Arc::new(|| {})).unwrap();
    let mut desk = Front::new(ends, Short, 0);
    let mut state = 31u64;
    let first = hex_of(transaction(&mut state).as_slice());
    let second = hex_of(transaction(&mut state).as_slice());
    let body = format!(
        "[{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\"{}\"]}},{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_sendRawTransaction\",\"params\":[\"{}\"]}},{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_blockNumber\",\"params\":[]}}]",
        first, second
    );
    assert!(matches!(desk.submit(5, policy().scope, body.as_bytes()), rpc::Submitted::Later));
    let _ = desk.work();
    assert!(desk.settle().is_none());
    outbox.answer(5, 3, b"stray".to_vec());
    let _ = desk.work();
    assert!(desk.settle().is_none());
    let mut ledger = Ledger::new();
    answer_jobs(&mut inbox, &mut outbox, &mut ledger);
    let _ = desk.work();
    let (client, reply) = desk.settle().unwrap();
    let text = joined(reply.as_slice());
    let refused = text.windows(27).filter(|window| *window == b"transaction was not checked").count();
    assert!(client == 5 && refused == 2 && ledger.calls == 1);
}
