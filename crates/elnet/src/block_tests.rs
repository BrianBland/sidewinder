use crate::blocks::{Block, BlockFetch, Extra, Fate, FetchStats, Floor, Order, Target, Want, MOST_PIECES};
use crate::chain::{self, Fault};
use ethwire::message as wire;

const FAIR: u8 = 0;
const SHORT: u8 = 1;
const SKIP: u8 = 2;
const SILENT: u8 = 3;
const PIECES: u8 = 4;
const LIE_HEADER: u8 = 10;
const LIE_TX: u8 = 11;
const LIE_WITHDRAWAL: u8 = 12;
const LIE_OMMERS: u8 = 13;
const LIE_ORDER: u8 = 14;
const LIE_JUNK: u8 = 15;
const LIE_GAS: u8 = 16;
const LIE_LOG: u8 = 17;
const LIE_STATUS: u8 = 18;
const LIE_KIND: u8 = 19;
const LIE_PIECE: u8 = 20;
const LIE_LIST: u8 = 21;

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(count);
        while out.len() < count {
            out.push(self.next() as u8);
        }
        out
    }
}

#[derive(Clone)]
struct Log {
    address: Vec<u8>,
    topics: Vec<Vec<u8>>,
    data: Vec<u8>,
}

#[derive(Clone)]
struct Receipt {
    kind: u8,
    status: u64,
    gas: u64,
    logs: Vec<Log>,
}

#[derive(Clone)]
struct Withdrawal {
    index: u64,
    validator: u64,
    address: Vec<u8>,
    amount: u64,
}

#[derive(Clone)]
struct Model {
    transactions: Vec<Vec<u8>>,
    withdrawals: Option<Vec<Withdrawal>>,
    receipts: Vec<Receipt>,
    ommers: Vec<u8>,
    list: Vec<u8>,
}

struct Made {
    number: u64,
    hash: [u8; 32],
    parent: [u8; 32],
    header: Vec<u8>,
    model: Model,
}

fn list(payload: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

fn logs_of(receipt: &Receipt) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    for log in receipt.logs.iter() {
        let mut fields: Vec<u8> = Vec::new();
        rlp::encode_bytes(&mut fields, log.address.as_slice());
        let mut topics: Vec<u8> = Vec::new();
        for topic in log.topics.iter() {
            rlp::encode_bytes(&mut topics, topic.as_slice());
        }
        fields.extend_from_slice(list(topics.as_slice()).as_slice());
        rlp::encode_bytes(&mut fields, log.data.as_slice());
        payload.extend_from_slice(list(fields.as_slice()).as_slice());
    }
    list(payload.as_slice())
}

fn wire_receipt(receipt: &Receipt) -> Vec<u8> {
    let mut fields: Vec<u8> = Vec::new();
    rlp::encode_u64(&mut fields, receipt.kind as u64);
    rlp::encode_u64(&mut fields, receipt.status);
    rlp::encode_u64(&mut fields, receipt.gas);
    fields.extend_from_slice(logs_of(receipt).as_slice());
    list(fields.as_slice())
}

fn wire_receipts(receipts: &[Receipt]) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    for receipt in receipts.iter() {
        payload.extend_from_slice(wire_receipt(receipt).as_slice());
    }
    list(payload.as_slice())
}

fn receipts_root(receipts: &[Receipt]) -> [u8; 32] {
    let mut encoded: Vec<Vec<u8>> = Vec::new();
    for receipt in receipts.iter() {
        let mut members: Vec<&[u8]> = Vec::new();
        for log in receipt.logs.iter() {
            members.push(log.address.as_slice());
            for topic in log.topics.iter() {
                members.push(topic.as_slice());
            }
        }
        let mut bloom = [0u8; 256];
        types::bloom_add_many(&mut bloom, members.as_slice());
        let mut fields: Vec<u8> = Vec::new();
        rlp::encode_u64(&mut fields, receipt.status);
        rlp::encode_u64(&mut fields, receipt.gas);
        rlp::encode_bytes(&mut fields, &bloom);
        fields.extend_from_slice(logs_of(receipt).as_slice());
        let mut whole: Vec<u8> = Vec::new();
        if receipt.kind != 0 {
            whole.push(receipt.kind);
        }
        whole.extend_from_slice(list(fields.as_slice()).as_slice());
        encoded.push(whole);
    }
    let items: Vec<&[u8]> = encoded.iter().map(|item| item.as_slice()).collect();
    types::ordered_trie_root(items.as_slice())
}

fn withdrawal_of(withdrawal: &Withdrawal) -> Vec<u8> {
    let mut fields: Vec<u8> = Vec::new();
    rlp::encode_u64(&mut fields, withdrawal.index);
    rlp::encode_u64(&mut fields, withdrawal.validator);
    rlp::encode_bytes(&mut fields, withdrawal.address.as_slice());
    rlp::encode_u64(&mut fields, withdrawal.amount);
    list(fields.as_slice())
}

fn body_of(model: &Model) -> Vec<u8> {
    let mut transactions: Vec<u8> = Vec::new();
    for envelope in model.transactions.iter() {
        wire::put_transaction(&mut transactions, envelope.as_slice());
    }
    let mut payload = list(transactions.as_slice());
    payload.extend_from_slice(model.ommers.as_slice());
    match &model.withdrawals {
        Some(withdrawals) => {
            let mut items: Vec<u8> = Vec::new();
            for withdrawal in withdrawals.iter() {
                items.extend_from_slice(withdrawal_of(withdrawal).as_slice());
            }
            payload.extend_from_slice(list(items.as_slice()).as_slice());
        }
        None => {}
    }
    list(payload.as_slice())
}

fn make(dice: &mut Dice, parent: [u8; 32], number: u64) -> Made {
    let old = number % 7 == 0;
    let count = if number % 5 == 0 { 0 } else { 1 + dice.below(6) };
    let mut model = Model { transactions: Vec::new(), withdrawals: None, receipts: Vec::new(), ommers: vec![0xc0], list: Vec::new() };
    rlp::encode_u64(&mut model.list, number);
    model.list = list(model.list.as_slice());
    let mut gas: u64 = 0;
    let mut index: u64 = 0;
    while index < count {
        let kind = dice.below(3) as u8;
        let mut fields: Vec<u8> = Vec::new();
        rlp::encode_u64(&mut fields, number * 100 + index);
        let size = 1 + dice.below(90) as usize;
        rlp::encode_bytes(&mut fields, dice.bytes(size).as_slice());
        let mut envelope: Vec<u8> = Vec::new();
        if kind != 0 {
            envelope.push(kind);
        }
        envelope.extend_from_slice(list(fields.as_slice()).as_slice());
        model.transactions.push(envelope);
        gas += 21000 + dice.below(100000);
        let mut logs: Vec<Log> = Vec::new();
        let log_count = 1 + dice.below(2);
        let mut log: u64 = 0;
        while log < log_count {
            let mut topics: Vec<Vec<u8>> = Vec::new();
            let topic_count = 1 + dice.below(3);
            let mut topic: u64 = 0;
            while topic < topic_count {
                topics.push(dice.bytes(32));
                topic += 1;
            }
            let size = dice.below(70) as usize;
            logs.push(Log { address: dice.bytes(20), topics: topics, data: dice.bytes(size) });
            log += 1;
        }
        model.receipts.push(Receipt { kind: kind, status: dice.below(2), gas: gas, logs: logs });
        index += 1;
    }
    if !old {
        let mut withdrawals: Vec<Withdrawal> = Vec::new();
        let many = 1 + dice.below(4);
        let mut at: u64 = 0;
        while at < many {
            withdrawals.push(Withdrawal { index: number * 16 + at, validator: dice.below(1 << 20), address: dice.bytes(20), amount: 1 + dice.below(1 << 30) });
            at += 1;
        }
        model.withdrawals = Some(withdrawals);
    }
    let envelopes: Vec<&[u8]> = model.transactions.iter().map(|item| item.as_slice()).collect();
    let transactions_root = types::ordered_trie_root(envelopes.as_slice());
    let mut fields: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut fields, &parent);
    rlp::encode_bytes(&mut fields, &keccak::keccak256(&[0xc0]));
    rlp::encode_bytes(&mut fields, dice.bytes(20).as_slice());
    rlp::encode_bytes(&mut fields, dice.bytes(32).as_slice());
    rlp::encode_bytes(&mut fields, &transactions_root);
    rlp::encode_bytes(&mut fields, &receipts_root(model.receipts.as_slice()));
    rlp::encode_bytes(&mut fields, &[0u8; 256]);
    rlp::encode_u64(&mut fields, 0);
    rlp::encode_u64(&mut fields, number);
    rlp::encode_u64(&mut fields, 60_000_000);
    rlp::encode_u64(&mut fields, gas);
    rlp::encode_u64(&mut fields, 1_700_000_000 + number * 12);
    rlp::encode_bytes(&mut fields, b"made");
    rlp::encode_bytes(&mut fields, dice.bytes(32).as_slice());
    rlp::encode_bytes(&mut fields, &[0u8; 8]);
    rlp::encode_u64(&mut fields, 7);
    match &model.withdrawals {
        Some(withdrawals) => {
            let encoded: Vec<Vec<u8>> = withdrawals.iter().map(withdrawal_of).collect();
            let items: Vec<&[u8]> = encoded.iter().map(|item| item.as_slice()).collect();
            rlp::encode_bytes(&mut fields, &types::ordered_trie_root(items.as_slice()));
            rlp::encode_u64(&mut fields, 0);
            rlp::encode_u64(&mut fields, 0);
            rlp::encode_bytes(&mut fields, dice.bytes(32).as_slice());
            rlp::encode_bytes(&mut fields, dice.bytes(32).as_slice());
            rlp::encode_bytes(&mut fields, &keccak::keccak256(model.list.as_slice()));
            rlp::encode_u64(&mut fields, number + 1000);
        }
        None => {}
    }
    let header = list(fields.as_slice());
    Made { number: number, hash: keccak::keccak256(header.as_slice()), parent: parent, header: header, model: model }
}

fn chain(dice: &mut Dice, world: &mut Vec<Made>, parent: [u8; 32], first: u64, count: u64) -> [u8; 32] {
    let mut parent = parent;
    let mut number = first;
    while number < first + count {
        let made = make(dice, parent, number);
        parent = made.hash;
        world.push(made);
        number += 1;
    }
    parent
}

fn find<'a>(world: &'a [Made], hash: &[u8; 32]) -> Option<&'a Made> {
    world.iter().find(|made| made.hash == *hash)
}

fn hashes_of(mut cursor: wire::HashCursor) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    loop {
        match cursor.next() {
            Some(Ok(hash)) => out.push(hash),
            _ => return out,
        }
    }
}

fn thin(kind: u8, items: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut index: usize = 0;
    for item in items.into_iter() {
        let keep = match kind {
            SHORT => index < 5,
            SKIP => index % 3 != 1,
            _ => true,
        };
        if keep {
            out.push(item);
        }
        index += 1;
    }
    out
}

fn serve(world: &[Made], kind: u8, eth: u64, code: u64, payload: &[u8]) -> Option<(u64, Vec<u8>)> {
    if kind == SILENT {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    if code == wire::GET_BLOCK_HEADERS {
        let request = wire::decode_get_block_headers(payload).expect("header request");
        assert!(request.reverse && request.skip == 0 && request.limit <= 1024);
        let mut cursor = match request.start {
            wire::BlockId::Hash(hash) => hash,
            wire::BlockId::Number(number) => world.iter().find(|made| made.number == number).map_or([0; 32], |made| made.hash),
        };
        let limit = if kind == SHORT && request.limit > 40 { 40 } else { request.limit };
        let mut items: Vec<Vec<u8>> = Vec::new();
        while (items.len() as u64) < limit {
            match find(world, &cursor) {
                Some(made) => {
                    items.push(made.header.clone());
                    cursor = made.parent;
                }
                None => break,
            }
        }
        if kind == LIE_HEADER && items.len() > 0 {
            let last = items[0].len() - 1;
            items[0][last] ^= 1;
        }
        let slices: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
        wire::encode_response(request.request_id, slices.as_slice(), &mut out);
        return Some((wire::BLOCK_HEADERS, out));
    }
    if code == wire::GET_BLOCK_BODIES {
        let request = wire::decode_hash_request(payload).expect("body request");
        let hashes = hashes_of(request.hashes);
        assert!(hashes.len() <= 1024);
        let mut items: Vec<Vec<u8>> = Vec::new();
        for hash in hashes.iter() {
            let made = find(world, hash).expect("asked for a block nobody has");
            let mut model = made.model.clone();
            if kind == LIE_TX && model.transactions.len() > 0 {
                let last = model.transactions[0].len() - 1;
                model.transactions[0][last] ^= 1;
            }
            if kind == LIE_WITHDRAWAL {
                match model.withdrawals.as_mut() {
                    Some(withdrawals) => withdrawals[0].amount += 1,
                    None => {}
                }
            }
            if kind == LIE_OMMERS {
                model.ommers = vec![0xc1, 0xc0];
            }
            if kind == LIE_JUNK {
                let mut junk: Vec<u8> = Vec::new();
                rlp::encode_bytes(&mut junk, b"not a block body");
                items.push(junk);
            } else {
                items.push(body_of(&model));
            }
        }
        if kind == LIE_ORDER {
            items.reverse();
        }
        let items = thin(kind, items);
        let slices: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
        wire::encode_response(request.request_id, slices.as_slice(), &mut out);
        return Some((wire::BLOCK_BODIES, out));
    }
    if code == wire::GET_BLOCK_ACCESS_LISTS {
        assert!(eth >= 71);
        let request = wire::decode_hash_request(payload).expect("list request");
        let mut items: Vec<Vec<u8>> = hashes_of(request.hashes).iter().map(|hash| find(world, hash).map_or(vec![0x80], |made| made.model.list.clone())).collect();
        if kind == LIE_LIST {
            let last = items[0].len() - 1;
            items[0][last] ^= 1;
        }
        let slices: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
        wire::encode_response(request.request_id, slices.as_slice(), &mut out);
        return Some((wire::BLOCK_ACCESS_LISTS, out));
    }
    assert_eq!(code, wire::GET_RECEIPTS);
    let (id, first, hashes) = if eth >= 70 {
        let request = wire::decode_get_receipts70(payload).expect("receipt request");
        (request.request_id, request.first_receipt as usize, hashes_of(request.hashes))
    } else {
        let request = wire::decode_hash_request(payload).expect("receipt request");
        (request.request_id, 0, hashes_of(request.hashes))
    };
    assert!(hashes.len() <= 1024);
    let mut items: Vec<Vec<u8>> = Vec::new();
    let mut incomplete = false;
    let mut budget: usize = 3;
    let mut position: usize = 0;
    for hash in hashes.iter() {
        let made = find(world, hash).expect("asked for receipts nobody has");
        let mut receipts = made.model.receipts.clone();
        if receipts.len() > 0 {
            if kind == LIE_GAS {
                receipts[0].gas += 1;
            }
            if kind == LIE_LOG {
                receipts[0].logs[0].topics[0][5] ^= 1;
            }
            if kind == LIE_STATUS {
                receipts[0].status ^= 1;
            }
            if kind == LIE_KIND {
                receipts[0].kind = (receipts[0].kind + 1) % 3;
            }
            if kind == LIE_PIECE && position == 0 && first > 0 {
                let last = receipts.len() - 1;
                receipts[last].gas += 1;
            }
        }
        let from = if position == 0 { first } else { 0 };
        assert!(from <= receipts.len());
        let rest = &receipts[from..];
        position += 1;
        if kind == PIECES || kind == LIE_PIECE {
            if rest.len() > budget {
                if budget > 0 {
                    items.push(wire_receipts(&rest[..budget]));
                    incomplete = true;
                }
                break;
            }
            budget -= rest.len();
        }
        items.push(wire_receipts(rest));
    }
    let items = if incomplete { items } else { thin(kind, items) };
    let slices: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
    if eth >= 70 {
        wire::encode_receipts70(id, incomplete, slices.as_slice(), &mut out);
    } else {
        wire::encode_response(id, slices.as_slice(), &mut out);
    }
    Some((wire::RECEIPTS, out))
}

struct Mock {
    id: u64,
    eth: u64,
    kind: u8,
    delay: u64,
}

struct Parcel {
    due: u64,
    peer: u64,
    code: u64,
    data: Vec<u8>,
}

struct Bench {
    fetch: BlockFetch,
    now: u64,
    parcels: Vec<Parcel>,
    blocks: Vec<Block>,
    drops: Vec<(u64, Option<Fault>)>,
    most: usize,
}

const ROOMY: usize = 1 << 30;

fn bench(want: Want, held: usize, target: Target, floor: Floor) -> Bench {
    Bench { fetch: BlockFetch::new(want, held, target, floor, 1000), now: 1, parcels: Vec::new(), blocks: Vec::new(), drops: Vec::new(), most: 0 }
}

fn at(made: &Made) -> Target {
    Target { hash: made.hash, number: Some(made.number) }
}

fn join(bench: &mut Bench, mocks: &[Mock]) {
    for mock in mocks {
        bench.fetch.add_peer(mock.id, mock.eth, 0, u64::MAX);
    }
}

fn run_with(bench: &mut Bench, until: impl Fn(&Bench) -> bool, mut answer: impl FnMut(&Bench, u64, u64, &[u8]) -> Option<(u64, Vec<u8>, u64)>) {
    for _ in 0..20_000 {
        bench.fetch.poll(bench.now);
        for order in bench.fetch.take_orders() {
            match order {
                Order::Send { peer, code, payload } => {
                    if let Some((code, data, delay)) = answer(bench, peer, code, payload.as_slice()) {
                        bench.parcels.push(Parcel { due: bench.now + delay, peer, code, data });
                    }
                }
                Order::Drop { peer, fault } => bench.drops.push((peer, fault)),
            }
        }
        for parcel in std::mem::take(&mut bench.parcels) {
            if parcel.due <= bench.now {
                bench.fetch.hear(parcel.peer, parcel.code, parcel.data.as_slice(), bench.now);
            } else {
                bench.parcels.push(parcel);
            }
        }
        bench.most = bench.most.max(bench.fetch.held());
        bench.blocks.extend(bench.fetch.take_blocks(u64::MAX));
        bench.now += 10;
        if until(bench) {
            return;
        }
    }
    panic!("{:?} {:?}", bench.fetch.fate(), bench.fetch.stats());
}

fn is_over(bench: &Bench) -> bool {
    bench.fetch.fate() != Fate::Going
}

fn turn(bench: &mut Bench, world: &[Made], mocks: &[Mock], until: impl Fn(&Bench) -> bool) {
    run_with(bench, until, |_, peer, code, payload| {
        let mock = mocks.iter().find(|mock| mock.id == peer).expect("asked a peer nobody added");
        serve(world, mock.kind, mock.eth, code, payload).map(|(code, data)| (code, data, mock.delay))
    })
}

fn assert_blocks(world: &[Made], blocks: &[Block], want: Want, first: u64, last: u64) {
    assert_eq!(blocks.len() as u64, last - first + 1);
    for (block, number) in blocks.iter().zip(first..) {
        let made = find(world, &block.hash).expect("a block of no chain");
        assert_eq!((block.number, made.number), (number, number));
        assert!(block.header == made.header && block.parent == made.parent);
        assert!(block.body == body_of(&made.model) && block.transaction_count == made.model.transactions.len());
        match (&block.extra, want) {
            (Extra::Nothing, Want::Bodies) => {}
            (Extra::Receipts(receipts), Want::Receipts) => assert!(*receipts == wire_receipts(made.model.receipts.as_slice())),
            (Extra::AccessList(list), Want::AccessLists) => assert!(*list == made.model.list),
            (Extra::Nothing, Want::AccessLists) => assert!(made.model.withdrawals.is_none()),
            _ => panic!("the wrong extra at {}", number),
        }
    }
}

fn world(seed: u64, first: u64, count: u64) -> Vec<Made> {
    let mut world: Vec<Made> = Vec::new();
    chain(&mut Dice(seed), &mut world, [9u8; 32], first, count);
    world
}

fn fair(id: u64, eth: u64) -> Mock {
    Mock { id, eth, kind: FAIR, delay: 10 }
}

#[test]
fn each_lie_about_a_block_is_blamed_on_its_teller_and_the_blocks_still_arrive() {
    let lies: [(u8, u64, Fault, Want); 12] = [
        (LIE_HEADER, 69, Fault::Header, Want::Bodies),
        (LIE_TX, 69, Fault::Body, Want::Receipts),
        (LIE_WITHDRAWAL, 70, Fault::Body, Want::Receipts),
        (LIE_OMMERS, 69, Fault::Body, Want::Receipts),
        (LIE_ORDER, 71, Fault::Body, Want::Receipts),
        (LIE_JUNK, 69, Fault::Malformed, Want::Receipts),
        (LIE_GAS, 69, Fault::Receipts, Want::Receipts),
        (LIE_LOG, 70, Fault::Receipts, Want::Receipts),
        (LIE_STATUS, 69, Fault::Receipts, Want::Receipts),
        (LIE_KIND, 71, Fault::Receipts, Want::Receipts),
        (LIE_PIECE, 70, Fault::Receipts, Want::Receipts),
        (LIE_LIST, 71, Fault::AccessList, Want::AccessLists),
    ];
    for (kind, eth, fault, want) in lies {
        let mut world = world(0x5eed_0001 + kind as u64, 1000, 150);
        if want == Want::Bodies {
            world = bare(1000, 150);
        }
        let mocks = [Mock { id: 1, eth, kind, delay: 10 }, fair(2, 71)];
        let mut bench = bench(want, ROOMY, at(&world[149]), Floor::Count(100));
        join(&mut bench, &mocks[..1]);
        turn(&mut bench, &world, &mocks, |bench| !bench.drops.is_empty());
        assert_eq!(bench.drops, [(1, Some(fault))], "lie {}", kind);
        assert_eq!(bench.fetch.fate(), Fate::Going);
        join(&mut bench, &mocks[1..]);
        turn(&mut bench, &world, &mocks, is_over);
        assert_eq!(bench.drops.len(), 1);
        assert_blocks(&world, &bench.blocks, want, 1050, 1149);
    }
}

fn bare(first: u64, count: u64) -> Vec<Made> {
    let mut world: Vec<Made> = Vec::new();
    let mut parent = [9u8; 32];
    for number in first..first + count {
        let mut model = Model { transactions: vec![vec![2, 0xc1, number as u8 & 0x7f]], withdrawals: Some(Vec::new()), receipts: Vec::new(), ommers: vec![0xc0], list: vec![0xc0] };
        if number % 3 == 0 {
            model.withdrawals = None;
        }
        let root = types::ordered_trie_root(&[model.transactions[0].as_slice()]);
        let header = types::Header {
            parent_hash: parent,
            ommers_hash: keccak::keccak256(&[0xc0]),
            beneficiary: [0; 20],
            state_root: [1; 32],
            transactions_root: root,
            receipts_root: [2; 32],
            logs_bloom: [0; 256],
            difficulty: u256::U256::ZERO,
            number,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            timestamp: number * 2,
            extra_data: &[],
            mix_hash: [0; 32],
            nonce: [0; 8],
            base_fee: Some(u256::U256::from_u64(7)),
            withdrawals_root: Some([5; 32]),
            blob_gas_used: None,
            excess_blob_gas: None,
            parent_beacon_block_root: None,
            requests_hash: None,
            block_access_list_hash: None,
            slot_number: None,
        };
        let mut raw = Vec::new();
        header.encode(&mut raw);
        world.push(Made { number, hash: keccak::keccak256(&raw), parent, header: raw, model });
        parent = keccak::keccak256(&world[world.len() - 1].header);
    }
    world
}

#[test]
fn bodies_alone_are_taken_without_the_root_that_replaces_withdrawals() {
    let world = bare(1, 90);
    let mut bench = bench(Want::Bodies, ROOMY, at(&world[89]), Floor::Known { hashes: [world[9].hash].into_iter().collect(), lowest: 11 });
    let mocks = [fair(1, 69), fair(2, 69)];
    join(&mut bench, &mocks);
    turn(&mut bench, &world, &mocks, is_over);
    assert!(bench.drops.is_empty() && bench.fetch.fate() == Fate::Done);
    assert_blocks(&world, &bench.blocks, Want::Bodies, 11, 90);
}

#[test]
fn peers_of_every_temper_deliver_the_last_blocks_and_a_moved_head_extends_them() {
    let mut dice = Dice(0x7a11_0002);
    let mut world: Vec<Made> = Vec::new();
    chain(&mut dice, &mut world, [3u8; 32], 5000, 700);
    let mocks = [
        fair(1, 69),
        Mock { id: 2, eth: 69, kind: SHORT, delay: 30 },
        Mock { id: 3, eth: 69, kind: SKIP, delay: 20 },
        Mock { id: 4, eth: 69, kind: SILENT, delay: 0 },
        Mock { id: 5, eth: 70, kind: PIECES, delay: 10 },
        Mock { id: 6, eth: 71, kind: FAIR, delay: 50 },
        Mock { id: 7, eth: 69, kind: LIE_TX, delay: 10 },
        Mock { id: 8, eth: 70, kind: LIE_GAS, delay: 10 },
    ];
    let mut bench = bench(Want::Receipts, ROOMY, at(&world[599]), Floor::Count(500));
    join(&mut bench, &mocks);
    turn(&mut bench, &world, &mocks, is_over);
    assert_eq!(bench.fetch.fate(), Fate::Done);
    assert_eq!(bench.fetch.top(), Some((5599, world[599].hash)));
    assert_blocks(&world, &bench.blocks, Want::Receipts, 5100, 5599);
    let mut liars: Vec<u64> = bench.drops.iter().filter(|(_, fault)| fault.is_some()).map(|(peer, _)| *peer).collect();
    liars.sort();
    assert_eq!(liars, [7, 8]);
    assert!(bench.drops.iter().all(|(peer, fault)| fault.is_some() || *peer == 4));

    bench.fetch.reach(5650, world[650].hash);
    bench.fetch.reach(5699, world[699].hash);
    bench.fetch.reach(5100, [7; 32]);
    assert_eq!(bench.fetch.fate(), Fate::Going);
    turn(&mut bench, &world, &mocks, is_over);
    assert_eq!(bench.fetch.fate(), Fate::Done);
    assert_blocks(&world, &bench.blocks, Want::Receipts, 5100, 5699);

    let (dropped, branch) = (bench.drops.len(), world[690].hash);
    let side = chain(&mut dice, &mut world, branch, 5691, 30);
    bench.fetch.reach(5720, side);
    turn(&mut bench, &world, &mocks, is_over);
    assert_eq!(bench.fetch.fate(), Fate::Apart(world[708].hash));
    assert_eq!(bench.drops.len(), dropped);
}

#[test]
fn a_long_way_back_is_walked_once_and_filled_window_by_window() {
    let world = bare(1, 9500);
    let mocks = [fair(1, 69), fair(2, 70), fair(3, 71)];
    let mut bench = bench(Want::Bodies, ROOMY, at(&world[9499]), Floor::Known { hashes: [world[99].hash].into_iter().collect(), lowest: 101 });
    join(&mut bench, &mocks);
    turn(&mut bench, &world, &mocks, is_over);
    assert!(bench.fetch.fate() == Fate::Done && bench.drops.is_empty());
    assert_blocks(&world, &bench.blocks, Want::Bodies, 101, 9500);
}

#[test]
fn headers_far_ahead_are_asked_for_by_number_at_once_and_believed_only_when_the_hashes_meet() {
    let (world, other) = (bare(1, 9500), bare(0, 9501));
    let walk = |strange: u64, ours: &[usize]| {
        let hashes = ours.iter().map(|at| world[*at].hash).collect();
        let mut bench = bench(Want::Bodies, ROOMY, at(&world[9499]), Floor::Known { hashes, lowest: 101 });
        join(&mut bench, &[fair(1, 69), fair(2, 70), fair(3, 71)]);
        let mut walked = 0;
        run_with(&mut bench, is_over, |bench, peer, code, payload| {
            walked = if bench.fetch.top().is_none() { bench.now } else { walked };
            let by_number = code == wire::GET_BLOCK_HEADERS && matches!(wire::decode_get_block_headers(payload).unwrap().start, wire::BlockId::Number(_));
            let chain = if by_number && peer <= strange { &other } else { &world };
            serve(chain, FAIR, 69, code, payload).map(|(code, data)| (code, data, 100))
        });
        assert_eq!((bench.fetch.fate(), bench.drops), (Fate::Done, Vec::new()), "{} {:?}", strange, ours);
        assert_blocks(&world, &bench.blocks, Want::Bodies, ours[ours.len() - 1] as u64 + 2, 9500);
        walked
    };
    let (fast, mixed, slow) = (walk(0, &[99]), walk(1, &[99]), walk(3, &[99]));
    assert!(fast < 300 && fast < mixed && mixed < slow && slow > 900, "{} {} {}", fast, mixed, slow);
    for ours in [[99, 4000], [99, 8475], [99, 8474], [99, 8000]] {
        walk(0, &ours);
    }
}

#[test]
fn a_chain_that_does_not_meet_ours_is_told_apart() {
    let world = bare(1, 30);
    let mocks = [fair(1, 69)];
    let mut below = bench(Want::AccessLists, ROOMY, Target { hash: world[29].hash, number: None }, Floor::Known { hashes: [[9; 32]].into_iter().collect(), lowest: 10 });
    join(&mut below, &mocks);
    turn(&mut below, &world, &mocks, is_over);
    assert_eq!(below.fetch.fate(), Fate::Apart(world[8].hash));
    let mut misnumbered = bench(Want::Bodies, ROOMY, Target { hash: world[29].hash, number: Some(31) }, Floor::Count(5));
    join(&mut misnumbered, &mocks);
    turn(&mut misnumbered, &world, &mocks, is_over);
    assert_eq!(misnumbered.fetch.fate(), Fate::Apart(world[29].hash));
    assert!(below.blocks.is_empty() && misnumbered.blocks.is_empty() && below.drops.is_empty() && misnumbered.drops.is_empty());
}

#[test]
fn access_lists_come_from_the_peers_that_have_them() {
    let world = world(0xacce_0001, 100, 60);
    let mocks = [fair(1, 71), fair(2, 69), fair(3, 71)];
    let mut bench = bench(Want::AccessLists, ROOMY, Target { hash: world[59].hash, number: None }, Floor::Known { hashes: [world[19].hash].into_iter().collect(), lowest: 0 });
    join(&mut bench, &mocks);
    turn(&mut bench, &world, &mocks, is_over);
    assert!(bench.drops.is_empty() && bench.fetch.fate() == Fate::Done);
    assert_blocks(&world, &bench.blocks, Want::AccessLists, 120, 159);
}

#[test]
fn a_body_and_its_receipts_answer_to_the_roots_of_their_header() {
    let world = world(0xb0d1_0003, 2001, 12);
    assert!(chain::read_header(b"junk").is_err());
    assert!(chain::read_header(list(&[0x01, 0x02]).as_slice()).is_err());
    for made in world.iter() {
        let info = chain::read_header(made.header.as_slice()).expect("a header");
        assert!(info.hash == made.hash && info.parent == made.parent && info.number == made.number);
        let read = |model: &Model| chain::read_body(&rlp::decode_exact(body_of(model).as_slice()).expect("a body")).expect("roots");
        let body = read(&made.model);
        assert!(body.ommers == info.roots.ommers && body.transactions == info.roots.transactions && body.withdrawals == info.roots.withdrawals);
        assert_eq!(body.transaction_count, made.model.transactions.len());
        let mut other = made.model.clone();
        other.withdrawals = if other.withdrawals.is_some() { None } else { Some(Vec::new()) };
        assert!(read(&other).withdrawals != info.roots.withdrawals);
        let receipts = wire_receipts(made.model.receipts.as_slice());
        let encodings = chain::encode_receipts(&rlp::decode_exact(receipts.as_slice()).expect("receipts")).expect("receipts");
        assert!(encodings.compact == receipts && encodings.root == info.roots.receipts);
    }
}

fn time_with(slow: u64) -> (u64, FetchStats) {
    let world = world(0xb0d1_0006, 7000, 300);
    let mocks = [
        Mock { id: 1, eth: 69, kind: FAIR, delay: slow },
        Mock { id: 2, eth: 70, kind: PIECES, delay: slow },
        Mock { id: 3, eth: 69, kind: SILENT, delay: 0 },
        Mock { id: 4, eth: 70, kind: PIECES, delay: 20 },
        Mock { id: 5, eth: 69, kind: SHORT, delay: 40 },
        fair(6, 69),
    ];
    let mut bench = bench(Want::Receipts, ROOMY, at(&world[199]), Floor::Count(200));
    join(&mut bench, &mocks);
    turn(&mut bench, &world, &mocks, is_over);
    for last in [239, 299] {
        bench.fetch.reach(world[last].number, world[last].hash);
        turn(&mut bench, &world, &mocks, is_over);
    }
    assert_eq!(bench.fetch.held(), 0);
    assert_blocks(&world, &bench.blocks, Want::Receipts, 7000, 7299);
    assert!(bench.drops.iter().all(|dropped| *dropped == (3, None)));
    (bench.now, bench.fetch.stats())
}

#[test]
fn what_a_slow_peer_was_asked_for_is_asked_of_another() {
    let (time, stats) = time_with(6_000);
    assert!(time < 6_000 && stats.second > 0 && stats.requests < 400, "{} {:?}", time, stats);
}

fn held_at_most(limit: usize) -> (usize, usize, usize) {
    let world = world(0xb0d1_0004, 7000, 400);
    let mocks = [fair(1, 69), Mock { id: 2, eth: 70, kind: FAIR, delay: 30 }, Mock { id: 3, eth: 69, kind: SILENT, delay: 0 }, Mock { id: 4, eth: 71, kind: FAIR, delay: 20 }];
    let mut bench = bench(Want::Receipts, limit, at(&world[399]), Floor::Count(400));
    join(&mut bench, &mocks);
    turn(&mut bench, &world, &mocks, is_over);
    assert_eq!(bench.fetch.held(), 0);
    assert_blocks(&world, &bench.blocks, Want::Receipts, 7000, 7399);
    let sizes: Vec<usize> = world.iter().map(|made| body_of(&made.model).len() + wire_receipts(&made.model.receipts).len()).collect();
    (bench.most, sizes.iter().sum(), sizes.iter().copied().max().unwrap())
}

#[test]
fn blocks_ahead_of_the_next_one_are_held_only_up_to_a_limit() {
    let (free, total, largest) = held_at_most(usize::MAX);
    assert!(free * 4 > total, "{} {}", free, total);
    let limit = total / 40;
    let (most, _, _) = held_at_most(limit);
    assert!(most <= limit + 4 * 2 * 24 * largest && most < free, "{} {} {} {}", most, limit, largest, free);
}

#[test]
fn receipt_pieces_without_an_end_are_refused_at_a_limit_and_their_sender_is_dropped() {
    let world = world(0x5eed_0077, 1000, 20);
    let mut bench = bench(Want::Receipts, ROOMY, at(&world[19]), Floor::Count(10));
    let mocks = [fair(1, 70), fair(2, 70)];
    join(&mut bench, &mocks);
    let filler = Receipt { kind: 0, status: 1, gas: 21000, logs: vec![Log { address: vec![7u8; 20], topics: Vec::new(), data: vec![0u8; 3 << 20] }] };
    let piece = wire_receipts(&[filler]);
    let endless = |peer: u64, code: u64, payload: &[u8]| {
        if peer == 1 && code == wire::GET_RECEIPTS {
            let request = wire::decode_get_receipts70(payload).expect("receipt request");
            let mut out: Vec<u8> = Vec::new();
            wire::encode_receipts70(request.request_id, true, &[piece.as_slice()], &mut out);
            return Some((wire::RECEIPTS, out, 10));
        }
        serve(&world, FAIR, 70, code, payload).map(|(code, data)| (code, data, 10))
    };
    run_with(&mut bench, |bench| !bench.drops.is_empty() || is_over(bench), |_, peer, code, payload| endless(peer, code, payload));
    run_with(&mut bench, is_over, |_, peer, code, payload| endless(peer, code, payload));
    assert!(bench.drops.iter().all(|dropped| *dropped == (1, Some(Fault::Receipts))), "{:?}", bench.drops);
    assert_blocks(&world, &bench.blocks, Want::Receipts, 1010, 1019);
}

#[test]
fn a_block_that_comes_in_too_many_pieces_goes_to_another_peer_and_its_sender_is_slow_not_a_liar() {
    let world = world(0x5eed_00aa, 1000, 20);
    let drop = Receipt { kind: 0, status: 1, gas: 21000, logs: Vec::new() };
    let piece = wire_receipts(&[drop]);
    let mut bench = bench(Want::Receipts, ROOMY, at(&world[19]), Floor::Count(10));
    join(&mut bench, &[fair(1, 70)]);
    let mut dripped: u32 = 0;
    run_with(&mut bench, |bench| !bench.drops.is_empty(), |_, _, code, payload| {
        if code != wire::GET_RECEIPTS {
            return serve(&world, FAIR, 70, code, payload).map(|(code, data)| (code, data, 0));
        }
        let request = wire::decode_get_receipts70(payload).expect("receipt request");
        let mut out: Vec<u8> = Vec::new();
        wire::encode_receipts70(request.request_id, true, &[piece.as_slice()], &mut out);
        dripped += 1;
        Some((wire::RECEIPTS, out, 0))
    });
    assert!(bench.drops == [(1, None)] && dripped >= MOST_PIECES && dripped <= 2 * MOST_PIECES, "{}", dripped);
    join(&mut bench, &[fair(2, 70)]);
    turn(&mut bench, &world, &[fair(2, 70)], is_over);
    assert_blocks(&world, &bench.blocks, Want::Receipts, 1010, 1019);
}

#[test]
fn peers_that_have_a_block_only_later_are_asked_again() {
    let world = world(0x1a7e_0001, 100, 30);
    for late in [wire::GET_BLOCK_HEADERS, wire::GET_BLOCK_BODIES, wire::GET_BLOCK_ACCESS_LISTS] {
        let mut bench = bench(Want::AccessLists, ROOMY, Target { hash: world[29].hash, number: None }, Floor::Known { hashes: [world[19].hash].into_iter().collect(), lowest: 0 });
        for id in [1, 2] {
            bench.fetch.add_peer(id, 71, 0, 110);
        }
        run_with(&mut bench, is_over, |bench, _, code, payload| {
            let mut out: Vec<u8> = Vec::new();
            if code != late || bench.now > 5_000 {
                return serve(&world, FAIR, 71, code, payload).map(|(code, data)| (code, data, 0));
            }
            let id = if code == wire::GET_BLOCK_HEADERS { wire::decode_get_block_headers(payload).unwrap().request_id } else { wire::decode_hash_request(payload).unwrap().request_id };
            wire::encode_response(id, &[], &mut out);
            Some((code + 1, out, 0))
        });
        assert!(bench.drops.is_empty() && bench.fetch.stats().empty > 0 && bench.now < 8_000);
        assert_blocks(&world, &bench.blocks, Want::AccessLists, 120, 129);
    }
}

#[test]
fn one_fetch_after_another_begins_with_another_peer() {
    let mut first: Vec<u64> = Vec::new();
    for id in 100..107 {
        let mut fetch = BlockFetch::new(Want::Bodies, ROOMY, Target { hash: [1; 32], number: None }, Floor::Count(3), id);
        for peer in 1..=7 {
            fetch.add_peer(peer, 69, 0, 9);
        }
        fetch.poll(0);
        let orders = fetch.take_orders();
        assert_eq!(orders.len(), 1);
        if let Order::Send { peer, .. } = &orders[0] {
            first.push(*peer);
        }
    }
    first.sort();
    assert_eq!(first, [1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn an_answer_nobody_asked_for_changes_nothing_and_one_of_the_wrong_kind_ends_its_sender() {
    let world = bare(1, 5);
    let mut fetch = BlockFetch::new(Want::Bodies, ROOMY, at(&world[4]), Floor::Count(3), 100);
    fetch.add_peer(1, 69, 0, 9);
    fetch.add_peer(2, 69, 0, 9);
    fetch.poll(0);
    let orders = fetch.take_orders();
    let Order::Send { peer, code, payload } = &orders[0] else { panic!("no request") };
    let (answer, data) = serve(&world, FAIR, 69, *code, payload).unwrap();
    fetch.hear(3 - *peer, answer, &data, 5);
    assert!(fetch.take_orders().is_empty() && fetch.top().is_none());
    fetch.hear(*peer, wire::BLOCK_BODIES, &data, 5);
    assert!(matches!(fetch.take_orders().as_slice(), [Order::Drop { fault: Some(Fault::Unasked), .. }]));
}
